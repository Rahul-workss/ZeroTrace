// client/src/App.jsx
import React, { useEffect, useRef, useState } from "react";
import io from "socket.io-client";
import nacl from "tweetnacl";
import { v4 as uuidv4 } from "uuid";
import "./index.css";
import { wrapPrivateKeyWithPassphrase, unwrapPrivateKeyWithPassphrase } from "./cryptoKeyWrap";

// CONFIG
const SERVER = "http://localhost:4000"; // change if server runs elsewhere
const MESSAGE_TTL_MS = 60 * 1000; // 60s ephemeral life
const CRYSTAL_ANIM_MS = 1100; // must match CSS shard animation duration

// ---------- binary <-> base64 helpers ----------
function u8ToBase64(u8) {
  const CHUNK = 0x8000;
  let i = 0;
  let s = "";
  while (i < u8.length) {
    s += String.fromCharCode.apply(null, u8.subarray(i, Math.min(i + CHUNK, u8.length)));
    i += CHUNK;
  }
  return btoa(s);
}
function base64ToU8(b64) {
  const bin = atob(b64);
  const len = bin.length;
  const u8 = new Uint8Array(len);
  for (let i = 0; i < len; i++) u8[i] = bin.charCodeAt(i);
  return u8;
}

// ---------- crypto helpers ----------
function randBytes(n) {
  const a = new Uint8Array(n);
  if (typeof crypto !== "undefined" && crypto.getRandomValues) {
    crypto.getRandomValues(a);
    return a;
  }
  for (let i = 0; i < n; i++) a[i] = Math.floor(Math.random() * 256);
  return a;
}

async function deriveLocalKey(privateKeyU8) {
  if (window.crypto && window.crypto.subtle && typeof window.crypto.subtle.digest === "function") {
    const hash = await window.crypto.subtle.digest("SHA-256", privateKeyU8);
    return new Uint8Array(hash); // 32 bytes
  }
  return privateKeyU8.slice(0, 32);
}

function secretEncrypt(keyU8, plaintext) {
  const nonce = randBytes(24);
  const ptU8 = new TextEncoder().encode(plaintext);
  const ct = nacl.secretbox(ptU8, nonce, keyU8);
  return { ct: u8ToBase64(ct), nonce: u8ToBase64(nonce) };
}
function secretDecrypt(keyU8, ct_b64, nonce_b64) {
  const ct = base64ToU8(ct_b64);
  const nonce = base64ToU8(nonce_b64);
  const opened = nacl.secretbox.open(ct, nonce, keyU8);
  if (!opened) throw new Error("secretbox open failed");
  return new TextDecoder().decode(opened);
}

function encryptForRecipient(recipientPubU8, message) {
  const eph = nacl.box.keyPair();
  const nonce = randBytes(24);
  const msgU8 = new TextEncoder().encode(message);
  const ct = nacl.box(msgU8, nonce, recipientPubU8, eph.secretKey);
  return {
    ciphertext: u8ToBase64(ct),
    nonce: u8ToBase64(nonce),
    ephemeralPub: u8ToBase64(eph.publicKey),
  };
}

function decryptFromSender(ephemeralPub_b64, ciphertext_b64, nonce_b64, myPrivU8) {
  const ephPub = base64ToU8(ephemeralPub_b64);
  const ct = base64ToU8(ciphertext_b64);
  const nonce = base64ToU8(nonce_b64);
  const opened = nacl.box.open(ct, nonce, ephPub, myPrivU8);
  if (!opened) throw new Error("decryption failed");
  return new TextDecoder().decode(opened);
}

// ---------- MAIN APP ----------
export default function App() {
  const [name, setName] = useState("");
  const [userId, setUserId] = useState("");
  const [recipientId, setRecipientId] = useState("");
  const [selectedId, setSelectedId] = useState("");
  const [messageText, setMessageText] = useState("");
  const [messages, setMessages] = useState([]);
  const [isUnlocked, setIsUnlocked] = useState(false);

  const keypairRef = useRef({ publicKey: null, privateKey: null });
  const localKeyRef = useRef(null);
  const socketRef = useRef(null);
  const pubkeyCacheRef = useRef({});
  const timersRef = useRef({});

  useEffect(() => {
    const wrapped = localStorage.getItem("sc_wrapped_key_v1");
    if (wrapped) {
      try {
        const obj = JSON.parse(wrapped);
        keypairRef.current.publicKey = base64ToU8(obj.publicKey);
      } catch {}
    } else {
      const raw = localStorage.getItem("sc_id_keys_v1");
      if (raw) {
        try {
          const p = JSON.parse(raw);
          keypairRef.current.publicKey = base64ToU8(p.publicKey);
          keypairRef.current.privateKey = base64ToU8(p.privateKey);
          (async () => {
            localKeyRef.current = await deriveLocalKey(keypairRef.current.privateKey);
            setIsUnlocked(true);
            ensureSocketConnected();
            loadEncryptedHistory();
          })();
        } catch {}
      }
    }
    if (localKeyRef.current) loadEncryptedHistory();

    return () => {
      if (socketRef.current) socketRef.current.disconnect();
      Object.values(timersRef.current).forEach(t => clearTimeout(t));
    };
  }, []);

  function ensureSocketConnected() {
    if (!socketRef.current) {
      socketRef.current = io(SERVER);
      socketRef.current.on("connect", () => {
        if (userId) socketRef.current.emit("identify", { id: userId });
      });
      socketRef.current.on("message", onIncoming);
      socketRef.current.on("delete", onDeleteEvent);
    } else {
      if (userId && socketRef.current.connected) socketRef.current.emit("identify", { id: userId });
    }
  }

  async function fetchPubKey(id) {
    if (!id) return null;
    if (pubkeyCacheRef.current[id]) return pubkeyCacheRef.current[id];
    try {
      const res = await fetch(`${SERVER}/pubkey/${encodeURIComponent(id)}`);
      if (!res.ok) return null;
      const j = await res.json();
      const pk = base64ToU8(j.publicKey);
      pubkeyCacheRef.current[id] = pk;
      return pk;
    } catch { return null; }
  }

  async function handleRegister() {
    if (!name || !userId) return alert("enter name and id");
    const kp = nacl.box.keyPair();
    keypairRef.current.publicKey = kp.publicKey;
    keypairRef.current.privateKey = kp.secretKey;

    const pass = prompt("Enter a passphrase (min 12 chars) or leave blank:");
    if (pass && pass.length < 12) return alert("Use at least 12 characters");
    if (!pass) {
      localStorage.setItem("sc_id_keys_v1", JSON.stringify({
        publicKey: u8ToBase64(kp.publicKey),
        privateKey: u8ToBase64(kp.secretKey)
      }));
      localKeyRef.current = await deriveLocalKey(kp.secretKey);
      setIsUnlocked(true);
    } else {
      const wrapped = await wrapPrivateKeyWithPassphrase(kp.secretKey, pass);
      localStorage.setItem("sc_wrapped_key_v1", JSON.stringify({
        publicKey: u8ToBase64(kp.publicKey),
        wrappedKey: wrapped
      }));
      localKeyRef.current = await deriveLocalKey(kp.secretKey);
      setIsUnlocked(true);
    }

    try {
      await fetch(`${SERVER}/register`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ id: userId, name, publicKey: u8ToBase64(keypairRef.current.publicKey) })
      });
    } catch {}

    ensureSocketConnected();
  }

  async function handleUnlock() {
    const wrappedRaw = localStorage.getItem("sc_wrapped_key_v1");
    if (!wrappedRaw) return alert("No wrapped key found");
    try {
      const obj = JSON.parse(wrappedRaw);
      const pass = prompt("Enter passphrase:");
      if (!pass) return;
      const privU8 = await unwrapPrivateKeyWithPassphrase(obj.wrappedKey, pass);
      keypairRef.current.privateKey = privU8;
      localKeyRef.current = await deriveLocalKey(privU8);
      setIsUnlocked(true);
      ensureSocketConnected();
      loadEncryptedHistory();
      alert("Unlocked");
    } catch (e) {
      alert("Unlock failed: " + e.message);
    }
  }
  function handleLock() {
    keypairRef.current.privateKey = null;
    localKeyRef.current = null;
    setIsUnlocked(false);
  }

  async function handleSend() {
    if (!selectedId) return alert("Open a chat first");
    if (!messageText) return;
    const recPub = await fetchPubKey(selectedId);
    if (!recPub) return alert("Recipient public key not found");
    const enc = encryptForRecipient(recPub, messageText);
    const payload = {
      messageId: uuidv4(),
      from: userId,
      to: selectedId,
      ciphertext: enc.ciphertext,
      nonce: enc.nonce,
      ephemeralPub: enc.ephemeralPub,
      ts: Date.now()
    };

    socketRef.current.emit("send", payload);

    const row = { messageId: payload.messageId, from: userId, to: selectedId, text: messageText, me: true, ts: payload.ts, new: true };
    addMessageAndPersist(row);
    setMessageText("");
    scheduleDelete(payload.messageId, MESSAGE_TTL_MS);
  }

  function onIncoming(payload) {
    try {
      if (!keypairRef.current.privateKey) return;
      const text = decryptFromSender(payload.ephemeralPub, payload.ciphertext, payload.nonce, keypairRef.current.privateKey);
      const row = { messageId: payload.messageId, from: payload.from, to: payload.to, text, me: false, ts: payload.ts || Date.now(), new: true };
      addMessageAndPersist(row);
      scheduleDelete(payload.messageId, MESSAGE_TTL_MS);
    } catch (e) { console.error("decrypt fail", e); }
  }

  function addMessageAndPersist(row) {
    setMessages(prev => {
      const cutoff = Date.now() - MESSAGE_TTL_MS;
      const next = [...prev.filter(m => m.ts >= cutoff && !m.expiring), row];
      try {
        if (localKeyRef.current) {
          const enc = secretEncrypt(localKeyRef.current, JSON.stringify(next));
          localStorage.setItem("sc_history_v1", JSON.stringify(enc));
        }
      } catch {}
      setTimeout(() => {
        setMessages(curr => curr.map(m => (m.messageId === row.messageId ? { ...m, new: false } : m)));
      }, 500);
      return next;
    });
  }

  function scheduleDelete(messageId, ttl) {
    if (timersRef.current[messageId]) clearTimeout(timersRef.current[messageId]);
    const ttlTimer = setTimeout(() => {
      setMessages(prev => prev.map(m => (m.messageId === messageId ? { ...m, expiring: true } : m)));
      const animTimer = setTimeout(() => {
        setMessages(prev => prev.filter(m => m.messageId !== messageId));
        delete timersRef.current[messageId];
        if (socketRef.current && socketRef.current.connected) {
          socketRef.current.emit("delete", { messageId });
        }
      }, CRYSTAL_ANIM_MS);
      timersRef.current[messageId] = animTimer;
    }, ttl);
    timersRef.current[messageId] = ttlTimer;
  }

  function onDeleteEvent({ messageId }) {
    if (timersRef.current[messageId]) clearTimeout(timersRef.current[messageId]);
    setMessages(prev => prev.filter(m => m.messageId !== messageId));
  }

  function loadEncryptedHistory() {
    const hist = localStorage.getItem("sc_history_v1");
    if (!hist || !localKeyRef.current) return;
    try {
      const parsed = JSON.parse(hist);
      const txt = secretDecrypt(localKeyRef.current, parsed.ct, parsed.nonce);
      const arr = JSON.parse(txt || "[]");
      const live = arr.filter(m => Date.now() - m.ts < MESSAGE_TTL_MS);
      setMessages(live);
      live.forEach(m => {
        const delta = MESSAGE_TTL_MS - (Date.now() - m.ts);
        if (delta > 0) scheduleDelete(m.messageId, delta);
      });
    } catch {}
  }

  function openChat() { if (recipientId) setSelectedId(recipientId); }

  return (
    <div className="app">
      <div className="sidebar">
        <div className="logo" title="ZeroTrace">ZT</div>
        <div className="icon-btn" title="Chats">💬</div>
        <div className="icon-btn" title={isUnlocked ? "Unlocked" : "Locked"} onClick={() => (isUnlocked ? handleLock() : handleUnlock())}>
          {isUnlocked ? "🔓" : "🔒"}
        </div>
      </div>

      <div className="left">
        <div style={{ display: "flex", gap: 12, alignItems: "center" }}>
          <div>
            <div style={{ fontSize: 18, fontWeight: 800 }}>ZeroTrace</div>
            <div className="muted">Ephemeral E2E chat — messages auto-delete after 60s</div>
          </div>
        </div>

        <div>
          <input className="input" placeholder="Name" value={name} onChange={e => setName(e.target.value)} />
          <input className="input" placeholder="Your ID" value={userId} onChange={e => setUserId(e.target.value)} style={{ marginTop: 8 }} />
          <div style={{ display: "flex", gap: 8, marginTop: 10 }}>
            <button className="btn" onClick={handleRegister}>Register & Connect</button>
            <button className="btn-muted" onClick={handleUnlock}>Unlock</button>
            <button className="btn-muted" onClick={handleLock}>Lock</button>
          </div>
        </div>

        <div>
          <div className="muted">Open chat (type exact ID)</div>
          <input className="input" placeholder="Recipient ID (exact)" value={recipientId} onChange={e => setRecipientId(e.target.value)} style={{ marginTop: 8 }} />
          <button className="btn" onClick={openChat} style={{ marginTop: 12 }}>Open Chat</button>
        </div>

        <div style={{ marginTop: 14 }}>
          <div className="muted">Selected</div>
          <div style={{ fontWeight: 700, marginTop: 6 }}>{selectedId || <span className="muted">No contact</span>}</div>
        </div>
      </div>

      <div className="center">
        <div className="chat-header">
          <div>
            <div className="muted">Chat with</div>
            <div style={{ fontWeight: 700 }}>{selectedId || "Open a chat to send"}</div>
          </div>
          <div className="muted small">Messages remain visible for 60s</div>
        </div>

        <div className="chat-window">
          {messages.length === 0 ? (
            <div className="muted">No messages</div>
          ) : (
            messages.map(m => (
              <div
                key={m.messageId}
                className={`message ${m.me ? "me" : "other"} ${m.expiring ? "expiring" : ""} ${m.new ? "new" : ""}`}
              >
                <div className="msg-inner">{m.text}</div>
                <div className="shards" aria-hidden="true">
                  {[...Array(6)].map((_, i) => <span key={i} className={`shard s${i}`} />)}
                </div>
                <div className="muted" style={{ fontSize: 11, marginTop: 6 }}>{new Date(m.ts).toLocaleTimeString()}</div>
              </div>
            ))
          )}
        </div>

        <div className="send-row">
          <input className="send-input" placeholder={selectedId ? `Message ${selectedId}` : "Open a chat to send"} value={messageText} onChange={e => setMessageText(e.target.value)} />
          <button className="btn" onClick={handleSend}>Send</button>
        </div>
      </div>
    </div>
  );
}
