(async function() {
    const form = document.getElementById('webcare-pow-form');
    if (!form) {
        return;
    }
    const challenge = form.elements.webcare_pow_challenge.value;
    const target = form.dataset.target;
    const isMutatingPost = form.dataset.mutatingPost === '1';
    const postVerifiedMsg = form.dataset.postVerifiedMessage;
    const returnFallbackUrl = document.getElementById('webcare-return-link').href;

    // Pure-JS UTF-8 + SHA-256 fallback for plain HTTP / non-secure contexts without crypto.subtle
    function sha256HexFallback(str) {
        const bytes = [];
        for (let i = 0; i < str.length; i++) {
            let c = str.charCodeAt(i);
            if (c < 0x80) bytes.push(c);
            else if (c < 0x800) { bytes.push(0xc0 | (c >> 6), 0x80 | (c & 0x3f)); }
            else if (c < 0xd800 || c >= 0xe000) { bytes.push(0xe0 | (c >> 12), 0x80 | ((c >> 6) & 0x3f), 0x80 | (c & 0x3f)); }
            else {
                i++;
                c = 0x10000 + (((c & 0x3ff) << 10) | (str.charCodeAt(i) & 0x3ff));
                bytes.push(0xf0 | (c >> 18), 0x80 | ((c >> 12) & 0x3f), 0x80 | ((c >> 6) & 0x3f), 0x80 | (c & 0x3f));
            }
        }
        const K = [
            0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
            0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
            0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
            0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
            0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
            0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
            0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
            0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
        ];
        const H = [0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19];
        const bitLen = bytes.length * 8;
        bytes.push(0x80);
        while ((bytes.length % 64) !== 56) bytes.push(0);
        for (let i = 7; i >= 0; i--) bytes.push((bitLen / Math.pow(2, i * 8)) & 0xff);
        const w = new Array(64);
        const rotr = (n, x) => (x >>> n) | (x << (32 - n));
        for (let off = 0; off < bytes.length; off += 64) {
            for (let i = 0; i < 16; i++) {
                w[i] = (bytes[off + i * 4] << 24) | (bytes[off + i * 4 + 1] << 16) | (bytes[off + i * 4 + 2] << 8) | bytes[off + i * 4 + 3];
            }
            for (let i = 16; i < 64; i++) {
                const s0 = rotr(7, w[i - 15]) ^ rotr(18, w[i - 15]) ^ (w[i - 15] >>> 3);
                const s1 = rotr(17, w[i - 2]) ^ rotr(19, w[i - 2]) ^ (w[i - 2] >>> 10);
                w[i] = (w[i - 16] + s0 + w[i - 7] + s1) | 0;
            }
            let [a, b, c, d, e, f, g, h] = H;
            for (let i = 0; i < 64; i++) {
                const S1 = rotr(6, e) ^ rotr(11, e) ^ rotr(25, e);
                const ch = (e & f) ^ (~e & g);
                const t1 = (h + S1 + ch + K[i] + w[i]) | 0;
                const S0 = rotr(2, a) ^ rotr(13, a) ^ rotr(22, a);
                const maj = (a & b) ^ (a & c) ^ (b & c);
                const t2 = (S0 + maj) | 0;
                h = g; g = f; f = e; e = (d + t1) | 0;
                d = c; c = b; b = a; a = (t1 + t2) | 0;
            }
            H[0]=(H[0]+a)|0; H[1]=(H[1]+b)|0; H[2]=(H[2]+c)|0; H[3]=(H[3]+d)|0;
            H[4]=(H[4]+e)|0; H[5]=(H[5]+f)|0; H[6]=(H[6]+g)|0; H[7]=(H[7]+h)|0;
        }
        return H.map(v => (v >>> 0).toString(16).padStart(8, '0')).join('');
    }

    const hasWebCrypto = Boolean(window.crypto && window.crypto.subtle && window.TextEncoder);
    const enc = hasWebCrypto ? new TextEncoder() : null;
    async function digestHex(input) {
        if (hasWebCrypto) {
            const buf = await crypto.subtle.digest('SHA-256', enc.encode(input));
            return Array.from(new Uint8Array(buf)).map(b => b.toString(16).padStart(2, '0')).join('');
        }
        return sha256HexFallback(input);
    }

    let nonce = 0;
    while (true) {
        const hex = await digestHex(challenge + ':' + nonce);
        if (hex.startsWith(target)) {
            const solutionHeader = challenge + ':' + String(nonce);
            if (typeof fetch === 'function') {
                try {
                    await fetch(window.location.href, {
                        method: 'HEAD',
                        headers: { 'X-WebCare-PoW-Solution': solutionHeader },
                        credentials: 'same-origin'
                    });
                } catch (e) {}
            }
            if (isMutatingPost) {
                const statusEl = document.getElementById('webcare-status');
                const progEl = document.getElementById('webcare-progress');
                const actEl = document.getElementById('webcare-post-action');
                const retLink = document.getElementById('webcare-return-link');
                if (statusEl) statusEl.textContent = postVerifiedMsg;
                if (progEl) progEl.style.display = 'none';
                if (actEl) actEl.style.display = 'block';
                if (retLink) {
                    retLink.addEventListener('click', function(ev) {
                        if (window.history.length > 1) {
                            ev.preventDefault();
                            window.history.back();
                        } else {
                            retLink.href = returnFallbackUrl;
                        }
                    });
                }
                return;
            }
            document.getElementById('webcare-pow-nonce').value = String(nonce);
            if (typeof fetch === 'function') {
                window.location.reload();
            } else {
                document.getElementById('webcare-pow-form').submit();
            }
            return;
        }
        nonce++;
        if (nonce % 500 === 0) {
            await new Promise(resolve => setTimeout(resolve, 0));
        }
    }
})();
