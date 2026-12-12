(function () {
  'use strict';

  var STORAGE_KEY = 'ozon_rfbs_aes256_key_v2';
  var REMEMBER_MS = 7 * 24 * 60 * 60 * 1000;

  var metaEl = document.getElementById('ozon-enc-meta');
  var cipherEl = document.getElementById('ozon-enc-payload');
  if (!metaEl || !cipherEl) return;

  var meta = JSON.parse(metaEl.textContent.trim());
  var cipherB64 = cipherEl.textContent.replace(/\s+/g, '');

  function b64ToBytes(b64) {
    var bin = atob(b64);
    var out = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }

  function bytesToB64(buf) {
    var bytes = new Uint8Array(buf);
    var chunks = [];
    var step = 0x8000;
    for (var i = 0; i < bytes.length; i += step) {
      chunks.push(String.fromCharCode.apply(null, bytes.subarray(i, i + step)));
    }
    return btoa(chunks.join(''));
  }

  var saltBytes = b64ToBytes(meta.salt);
  var ivBytes = b64ToBytes(meta.iv);
  var aadBytes = new TextEncoder().encode(meta.page);
  var cipherBytes = b64ToBytes(cipherB64);

  function readCachedKey(storage) {
    try {
      var raw = storage.getItem(STORAGE_KEY);
      if (!raw) return null;
      var parsed = JSON.parse(raw);
      if (!parsed || parsed.salt !== meta.salt || !parsed.k) return null;
      if (parsed.exp && Date.now() > parsed.exp) {
        storage.removeItem(STORAGE_KEY);
        return null;
      }
      return parsed.k;
    } catch (e) {
      return null;
    }
  }

  function clearCachedKey() {
    try {
      window.sessionStorage.removeItem(STORAGE_KEY);
      window.localStorage.removeItem(STORAGE_KEY);
    } catch (e) {}
  }

  function saveCachedKey(rawKeyB64, remember) {
    var payload = JSON.stringify({
      salt: meta.salt,
      k: rawKeyB64,
      exp: remember ? (Date.now() + REMEMBER_MS) : 0
    });
    try {
      if (remember) {
        window.localStorage.setItem(STORAGE_KEY, payload);
        window.sessionStorage.removeItem(STORAGE_KEY);
      } else {
        window.sessionStorage.setItem(STORAGE_KEY, payload);
        window.localStorage.removeItem(STORAGE_KEY);
      }
    } catch (e) {}
  }

  async function deriveAesKey(password) {
    var enc = new TextEncoder();
    var baseKey = await window.crypto.subtle.importKey(
      'raw',
      enc.encode(password),
      'PBKDF2',
      false,
      ['deriveKey']
    );
    return window.crypto.subtle.deriveKey(
      {
        name: 'PBKDF2',
        salt: saltBytes,
        iterations: meta.iter,
        hash: 'SHA-256'
      },
      baseKey,
      { name: 'AES-GCM', length: 256 },
      true,
      ['decrypt']
    );
  }

  async function importRawAesKey(rawB64) {
    return window.crypto.subtle.importKey(
      'raw',
      b64ToBytes(rawB64),
      { name: 'AES-GCM', length: 256 },
      false,
      ['decrypt']
    );
  }

  async function decryptHtml(aesKey) {
    var plainBuf = await window.crypto.subtle.decrypt(
      {
        name: 'AES-GCM',
        iv: ivBytes,
        additionalData: aadBytes,
        tagLength: 128
      },
      aesKey,
      cipherBytes
    );
    return new TextDecoder().decode(plainBuf);
  }

  function mountDecryptedDocument(html) {
    function runWrite() {
      setTimeout(function () {
        document.open();
        document.write(html);
        document.close();
      }, 0);
    }
    if (document.readyState === 'complete') {
      runWrite();
    } else {
      window.addEventListener('load', runWrite, { once: true });
    }
  }

  function showGateUI() {
    var root = document.getElementById('ozon-vault-app');
    if (root) root.style.display = 'flex';

    var form = document.getElementById('ozon-vault-form');
    var input = document.getElementById('ozon-vault-input');
    var toggle = document.getElementById('ozon-vault-toggle');
    var remember = document.getElementById('ozon-vault-remember');
    var btn = document.getElementById('ozon-vault-btn');
    var err = document.getElementById('ozon-vault-err');

    if (!window.crypto || !window.crypto.subtle) {
      err.textContent = '当前浏览器上下文不支持 WebCrypto 加密接口，请使用 https:// 链接打开。';
      btn.disabled = true;
      return;
    }

    setTimeout(function () { input.focus(); }, 40);

    toggle.addEventListener('click', function () {
      var show = input.type === 'password';
      input.type = show ? 'text' : 'password';
      toggle.textContent = show ? '隐藏' : '显示';
      input.focus();
    });

    form.addEventListener('submit', async function (e) {
      e.preventDefault();
      var pw = (input.value || '').trim();
      if (!pw) {
        err.textContent = '请输入团队访问口令';
        input.focus();
        return;
      }
      err.textContent = '';
      btn.disabled = true;
      btn.textContent = '正在用 AES-256 解密页面...';
      try {
        var aesKey = await deriveAesKey(pw);
        var html = await decryptHtml(aesKey);
        var rawBuf = await window.crypto.subtle.exportKey('raw', aesKey);
        saveCachedKey(bytesToB64(rawBuf), !!remember.checked);
        mountDecryptedDocument(html);
      } catch (ex) {
        btn.disabled = false;
        btn.textContent = '解密并进入手册 →';
        err.textContent = '口令不正确或密文校验失败，请区分大小写后重试';
        input.select();
        input.focus();
      }
    });
  }

  async function boot() {
    if (window.crypto && window.crypto.subtle) {
      var cached = readCachedKey(window.sessionStorage) || readCachedKey(window.localStorage);
      if (cached) {
        try {
          var key = await importRawAesKey(cached);
          var html = await decryptHtml(key);
          mountDecryptedDocument(html);
          return;
        } catch (e) {
          clearCachedKey();
        }
      }
    }
    showGateUI();
  }

  boot();
})();
