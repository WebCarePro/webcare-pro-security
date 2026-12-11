(function(){
    var btn = document.getElementById('webcare-crashguard-copy-btn');
    var src = document.getElementById('webcare-crashguard-json-dossier');
    var manualBox = document.getElementById('webcare-crashguard-manual-copy');
    if (!btn || !src || btn.dataset.wcpBound === '1') { return; }
    btn.dataset.wcpBound = '1';
    var origHtml = btn.innerHTML;
    var resetTimer = null;

    function getFormattedDossier() {
        var raw = src.value || '';
        try {
            return JSON.stringify(JSON.parse(raw), null, 2);
        } catch (e) {
            return raw;
        }
    }

    function markCopied() {
        if (resetTimer) { clearTimeout(resetTimer); }
        btn.textContent = btn.getAttribute('data-copied-label') || '✓ Copied to Clipboard!';
        btn.style.color = '#047857';
        btn.style.backgroundColor = '#ecfdf5';
        btn.style.borderColor = '#a7f3d0';
        resetTimer = setTimeout(function() {
            btn.innerHTML = origHtml;
            btn.style.color = '';
            btn.style.backgroundColor = '';
            btn.style.borderColor = '';
        }, 3000);
    }

    function revealManual(text) {
        if (manualBox) {
            manualBox.value = text;
            manualBox.style.display = 'block';
            manualBox.focus();
            manualBox.select();
            try { manualBox.setSelectionRange(0, text.length); } catch (e) {}
        }
        btn.textContent = btn.getAttribute('data-manual-label') || 'Select & Press Ctrl+C Below';
    }

    function copyViaTextarea(text) {
        var ta = document.createElement('textarea');
        ta.value = text;
        ta.setAttribute('readonly', '');
        ta.style.position = 'fixed';
        ta.style.top = '0';
        ta.style.left = '-9999px';
        ta.style.opacity = '0';
        document.body.appendChild(ta);
        ta.focus();
        ta.select();
        try { ta.setSelectionRange(0, text.length); } catch (e) {}
        var ok = false;
        try {
            ok = document.execCommand('copy');
        } catch (e) {
            ok = false;
        }
        document.body.removeChild(ta);
        try { btn.focus(); } catch (e) {}
        return ok;
    }

    btn.addEventListener('click', function() {
        var text = getFormattedDossier();
        if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function' && window.isSecureContext) {
            navigator.clipboard.writeText(text).then(markCopied).catch(function() {
                if (copyViaTextarea(text)) {
                    markCopied();
                } else {
                    revealManual(text);
                }
            });
            return;
        }
        if (copyViaTextarea(text)) {
            markCopied();
        } else {
            revealManual(text);
        }
    });
})();
