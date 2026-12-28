/* 私密文章本地解锁：PBKDF2-HMAC-SHA256 + HMAC 密钥流 + 验签（纯 Web Crypto，无外部依赖）
   密文格式由 build.py 生成：base64( salt(16) + tag(32) + 密文 ) */
(function () {
  var ITER = 200000;

  function b64ToBytes(b64) {
    var bin = atob(b64);
    var out = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }

  function concat(a, b) {
    var out = new Uint8Array(a.length + b.length);
    out.set(a, 0);
    out.set(b, a.length);
    return out;
  }

  async function decrypt(payload, password) {
    var raw = b64ToBytes(payload);
    var salt = raw.slice(0, 16);
    var tag = raw.slice(16, 48);
    var ct = raw.slice(48);
    var subtle = crypto.subtle;

    var base = await subtle.importKey('raw', new TextEncoder().encode(password), 'PBKDF2', false, ['deriveBits']);
    var dkBits = await subtle.deriveBits(
      { name: 'PBKDF2', salt: salt, iterations: ITER, hash: 'SHA-256' }, base, 512);
    var dk = new Uint8Array(dkBits);
    var encKey = await subtle.importKey('raw', dk.slice(0, 32), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
    var macKey = await subtle.importKey('raw', dk.slice(32, 64), { name: 'HMAC', hash: 'SHA-256' }, false, ['verify']);

    var valid = await subtle.verify('HMAC', macKey, tag, concat(salt, ct));
    if (!valid) throw new Error('bad tag');

    var out = new Uint8Array(ct.length);
    var counter = new Uint32Array(1);
    var view = new DataView(counter.buffer);
    for (var i = 0; i < ct.length; i += 32) {
      view.setUint32(0, i / 32, false); // 大端 32 位计数器，与 Python to_bytes(4,'big') 一致
      var msg = concat(salt, new Uint8Array(counter.buffer));
      var sig = new Uint8Array(await subtle.sign('HMAC', encKey, msg));
      var n = Math.min(32, ct.length - i);
      for (var j = 0; j < n; j++) out[i + j] = ct[i + j] ^ sig[j];
    }
    return new TextDecoder().decode(out);
  }

  function unlock(box) {
    var payload = box.getAttribute('data-payload');
    var input = box.querySelector('.locked-input');
    var btn = box.querySelector('.locked-btn');
    var msg = box.querySelector('.locked-msg');
    var content = box.closest('.post-content');

    async function run() {
      var pw = input.value;
      if (!pw) { msg.textContent = '请输入密码'; return; }
      if (!window.crypto || !crypto.subtle) {
        msg.textContent = '当前环境不支持解密，请通过 https 或 localhost 访问';
        return;
      }
      btn.disabled = true;
      msg.textContent = '解锁中…';
      try {
        var html = await decrypt(payload, pw);
        content.innerHTML = html;
        if (window.codeblockResizer && typeof window.codeblockResizer === 'function') {
          window.codeblockResizer();
        }
      } catch (e) {
        msg.textContent = '密码错误，请重试';
        input.select();
      } finally {
        btn.disabled = false;
      }
    }

    btn.addEventListener('click', run);
    input.addEventListener('keydown', function (e) {
      if (e.key === 'Enter') { e.preventDefault(); run(); }
    });
  }

  document.querySelectorAll('.locked-box').forEach(unlock);
})();
