/**
 * PrivacyScrubber ZTDS Guard — WP-Admin Decryption & Reveal Controller
 * 
 * Runs exclusively in the authorized administrator's browser RAM.
 * Decrypts Dual-Envelope token maps using local keys.
 * 
 * @version 2.5.6
 * @license GPL-2.0+ / Commercial
 */

(function(window, document) {
    'use strict';

    if (window.__ZTDS_ADMIN_INITIALIZED__) return;
    window.__ZTDS_ADMIN_INITIALIZED__ = true;

    var defaultAdminConfig = {
        sitePublicKey: '',
        adminVaultSecret: '',
        adminKeyStorageKey: 'ztds_admin_private_key'
    };
    var adminConfig = Object.assign({}, defaultAdminConfig, (window.ZTDS_ADMIN_CONFIG && typeof window.ZTDS_ADMIN_CONFIG === 'object') ? window.ZTDS_ADMIN_CONFIG : {});

    function escapeHtml(str) {
        return String(str || '')
            .replace(/&/g, '&amp;')
            .replace(/</g, '&lt;')
            .replace(/>/g, '&gt;')
            .replace(/"/g, '&quot;')
            .replace(/'/g, '&#39;');
    }

    function escapeRegex(str) {
        return String(str || '').replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    }

    function base64ToUtf8(b64) {
        var binary = atob(b64);
        if (typeof TextDecoder !== 'undefined') {
            var bytes = new Uint8Array(binary.length);
            for (var i = 0; i < binary.length; i++) {
                bytes[i] = binary.charCodeAt(i);
            }
            return new TextDecoder('utf-8').decode(bytes);
        }
        return decodeURIComponent(escape(binary));
    }

    function base64UrlToUint8Array(b64u) {
        var b64 = String(b64u || '').replace(/-/g, '+').replace(/_/g, '/');
        while (b64.length % 4 !== 0) {
            b64 += '=';
        }
        var binary = atob(b64);
        var bytes = new Uint8Array(binary.length);
        for (var i = 0; i < binary.length; i++) {
            bytes[i] = binary.charCodeAt(i);
        }
        return bytes;
    }

    /**
     * Decrypts encrypted tokenMap payload
     */
    async function decryptPayload(payload, adminKey) {
        if (!payload || typeof payload !== 'string') return null;

        // Server-rewrapped AES-256-GCM Admin Vault Envelope (ztds_v3_gcm:<iv_b64u>:<ct_plus_tag_b64u>)
        if (payload.startsWith('ztds_v3_gcm:')) {
            try {
                var v3Parts = payload.slice('ztds_v3_gcm:'.length).split(':');
                if (v3Parts.length < 2) return null;
                var v3Secret = String(adminKey || adminConfig.adminVaultSecret || '');
                if (!v3Secret) return null;
                var v3Iv = base64UrlToUint8Array(v3Parts[0]);
                var v3Ct = base64UrlToUint8Array(v3Parts[1]);
                if (v3Iv.length !== 12 || v3Ct.length < 16) return null;
                var subtle = window.crypto && window.crypto.subtle;
                if (!subtle) return null;
                var secretDigest = await subtle.digest('SHA-256', new TextEncoder().encode(v3Secret));
                var v3Key = await subtle.importKey('raw', secretDigest, { name: 'AES-GCM' }, false, ['decrypt']);
                var v3Plain = await subtle.decrypt({ name: 'AES-GCM', iv: v3Iv }, v3Key, v3Ct);
                var v3Json = new TextDecoder('utf-8').decode(v3Plain);
                var parsedV3 = JSON.parse(v3Json, function(k, v) { return (k === '__proto__' || k === 'constructor' || k === 'prototype') ? undefined : v; });
                return (parsedV3 && typeof parsedV3 === 'object' && !Array.isArray(parsedV3)) ? parsedV3 : null;
            } catch (e) {
                console.error('[ZTDS Admin] AES-GCM admin vault decode failed', e);
                return null;
            }
        }

        // Legacy Server-rewrapped Admin Vault Envelope (ztds_v2_adm:<iv>:<hmac>:<b64>)
        if (payload.startsWith('ztds_v2_adm:')) {
            try {
                var admParts = payload.slice('ztds_v2_adm:'.length).split(':');
                if (admParts.length < 3) return null;
                var admIv = admParts[0];
                var admB64 = admParts.slice(2).join(':');
                var rawAdm = atob(admB64);
                var admKeyStr = String(adminKey || adminConfig.adminVaultSecret || adminConfig.sitePublicKey || '') + ':' + admIv;
                var admKeyBytes = new TextEncoder().encode(admKeyStr);
                if (!admKeyBytes.length) return null;
                var unmaskedAdm = new Uint8Array(rawAdm.length);
                for (var m = 0; m < rawAdm.length; m++) {
                    unmaskedAdm[m] = rawAdm.charCodeAt(m) ^ admKeyBytes[m % admKeyBytes.length];
                }
                var decodedAdmJson = new TextDecoder('utf-8').decode(unmaskedAdm);
                var parsedAdm = JSON.parse(decodedAdmJson, function(k, v) { return (k === '__proto__' || k === 'constructor' || k === 'prototype') ? undefined : v; });
                return (parsedAdm && typeof parsedAdm === 'object' && !Array.isArray(parsedAdm)) ? parsedAdm : null;
            } catch (e) {
                console.error('[ZTDS Admin] Admin vault decode failed', e);
                return null;
            }
        }

        // Keyed synchronous payload (ztds_v1_kxor:<iv>:<b64> or legacy ztds_v1_kxor:<b64>)
        if (payload.startsWith('ztds_v1_kxor:')) {
            try {
                var kxorBody = payload.slice('ztds_v1_kxor:'.length);
                var kxorIv = '';
                var kxorB64 = kxorBody;
                if (kxorBody.indexOf(':') !== -1) {
                    var kparts = kxorBody.split(':');
                    kxorIv = kparts[0];
                    kxorB64 = kparts.slice(1).join(':');
                }
                var rawXor = atob(kxorB64);
                var baseKey = String(adminKey || adminConfig.sitePublicKey || 'ZTDS_DEFAULT_IN_BROWSER_KEY_2026');
                var keyStr = kxorIv ? (baseKey + ':' + kxorIv) : baseKey;
                var keyBytes = new TextEncoder().encode(keyStr);
                var unmasked = new Uint8Array(rawXor.length);
                for (var j = 0; j < rawXor.length; j++) {
                    unmasked[j] = rawXor.charCodeAt(j) ^ keyBytes[j % keyBytes.length];
                }
                var decodedJson = new TextDecoder('utf-8').decode(unmasked);
                var parsedXor = JSON.parse(decodedJson, function(k, v) { return (k === '__proto__' || k === 'constructor' || k === 'prototype') ? undefined : v; });
                return (parsedXor && typeof parsedXor === 'object' && !Array.isArray(parsedXor)) ? parsedXor : null;
            } catch (e) {
                console.error('[ZTDS Admin] Keyed decode failed', e);
                return null;
            }
        }

        // Base64 sync payload
        if (payload.startsWith('ztds_v1_sync:') || payload.startsWith('ztds_v1_cf7:') || payload.startsWith('ztds_v1_b64:') || payload.startsWith('ztds_v1_plain:')) {
            try {
                var b64 = payload.slice(payload.indexOf(':') + 1);
                var jsonStr = base64ToUtf8(b64);
                var parsed = JSON.parse(jsonStr, function(k, v) { return (k === '__proto__' || k === 'constructor' || k === 'prototype') ? undefined : v; });
                return (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) ? parsed : null;
            } catch (e) {
                console.error('[ZTDS Admin] Base64 decode failed', e);
                return null;
            }
        }

        // AES-GCM encrypted payload
        if (payload.startsWith('ztds_v1_gcm:')) {
            try {
                var rawB64 = payload.slice('ztds_v1_gcm:'.length);
                var binary = atob(rawB64);
                var bytes = new Uint8Array(binary.length);
                for (var i = 0; i < binary.length; i++) {
                    bytes[i] = binary.charCodeAt(i);
                }

                var iv = bytes.slice(0, 12);
                var ciphertext = bytes.slice(12);

                var keyMaterial = adminKey || adminConfig.sitePublicKey || 'ZTDS_DEFAULT_IN_BROWSER_KEY_2026';
                var enc = new TextEncoder();
                var keyData = enc.encode(String(keyMaterial).padEnd(32, '0')).slice(0, 32);

                var cryptoKey = await window.crypto.subtle.importKey(
                    'raw',
                    keyData,
                    { name: 'AES-GCM' },
                    false,
                    ['decrypt']
                );

                var decrypted = await window.crypto.subtle.decrypt(
                    { name: 'AES-GCM', iv: iv },
                    cryptoKey,
                    ciphertext
                );

                var dec = new TextDecoder();
                var parsedGcm = JSON.parse(dec.decode(decrypted), function(k, v) { return (k === '__proto__' || k === 'constructor' || k === 'prototype') ? undefined : v; });
                return (parsedGcm && typeof parsedGcm === 'object' && !Array.isArray(parsedGcm)) ? parsedGcm : null;
            } catch (err) {
                console.error('[ZTDS Admin] Decryption error:', err);
                return null;
            }
        }

        return null;
    }

    /**
     * Replaces tokens in DOM elements with revealed values via safe DOM text-node traversal
     */
    function applyTokenMapToElement(element, tokenMap) {
        if (!element || !tokenMap || typeof tokenMap !== 'object') return;

        var validTokens = Object.keys(tokenMap).filter(function(k) {
            return (/^\[[A-Z0-9_]{2,32}_\d+\]$/.test(k) || /^email-\d+@ztds-redacted\.org$/i.test(k) || /^\+1000555\d{4,8}$/.test(k)) && typeof tokenMap[k] === 'string';
        }).sort(function(a, b) {
            return b.length - a.length;
        });

        if (validTokens.length === 0) return;

        var unifiedRegex = new RegExp('(' + validTokens.map(escapeRegex).join('|') + ')', 'g');
        var textNodes = [];
        if (document.createTreeWalker && typeof NodeFilter !== 'undefined') {
            var walker = document.createTreeWalker(element, NodeFilter.SHOW_TEXT, null, false);
            var n;
            while ((n = walker.nextNode())) {
                if (n.parentNode && n.parentNode.classList && n.parentNode.classList.contains('ztds-reveal-btn')) continue;
                if (n.nodeValue && unifiedRegex.test(n.nodeValue)) {
                    textNodes.push(n);
                }
                unifiedRegex.lastIndex = 0;
            }
        }

        if (textNodes.length > 0) {
            textNodes.forEach(function(textNode) {
                var parts = textNode.nodeValue.split(unifiedRegex);
                if (parts.length <= 1) return;
                var frag = document.createDocumentFragment();
                parts.forEach(function(part) {
                    if (!part) return;
                    if (Object.prototype.hasOwnProperty.call(tokenMap, part)) {
                        var span = document.createElement('span');
                        span.className = 'ztds-revealed-val';
                        span.dataset.ztdsOriginalToken = part;
                        span.dataset.ztdsRevealedValue = tokenMap[part];
                        span.style.cssText = 'background:#eff6ff;color:#0369a1;border:1px solid #7dd3fc;padding:2px 7px;border-radius:5px;font-weight:600;font-family:monospace;cursor:pointer;display:inline-block;margin:1px 0;transition:all 0.15s ease;';
                        span.title = 'Original token: ' + part + ' (Click to copy revealed value)';
                        span.textContent = tokenMap[part];
                        span.addEventListener('click', function(ev) {
                            ev.stopPropagation();
                            var valToCopy = span.dataset.ztdsRevealedValue || span.textContent;
                            if (navigator.clipboard && navigator.clipboard.writeText) {
                                navigator.clipboard.writeText(valToCopy).then(function() {
                                    span.textContent = 'Copied!';
                                    span.style.background = '#dcfce7';
                                    span.style.color = '#15803d';
                                    span.style.borderColor = '#86efac';
                                    setTimeout(function() {
                                        span.textContent = valToCopy;
                                        span.style.background = '#eff6ff';
                                        span.style.color = '#0369a1';
                                        span.style.borderColor = '#7dd3fc';
                                    }, 1400);
                                });
                            }
                        });
                        frag.appendChild(span);
                    } else {
                        frag.appendChild(document.createTextNode(part));
                    }
                });
                if (textNode.parentNode) {
                    textNode.parentNode.replaceChild(frag, textNode);
                }
            });
            return;
        }
    }

    /**
     * Re-masks revealed spans back to their original ZTDS tokens in local RAM
     */
    function restoreTokensInElement(element) {
        if (!element) return;
        var spans = element.querySelectorAll('span.ztds-revealed-val[data-ztds-original-token]');
        spans.forEach(function(span) {
            var tokenText = span.dataset.ztdsOriginalToken;
            if (tokenText && span.parentNode) {
                span.parentNode.replaceChild(document.createTextNode(tokenText), span);
            }
        });
        if (typeof element.normalize === 'function') {
            element.normalize();
        }
    }

    /**
     * Scans admin page for entries containing ZTDS tokens and adds Reveal controls
     */
    function scanAndEnhanceEntries() {
        var tokenRegex = /(?:\[[A-Z][A-Z0-9_]{1,31}_\d+\]|email-\d+@ztds-redacted\.org|\+1000555\d{4,8})/i;

        // Look for entries in common form tables
        var candidates = document.querySelectorAll('.wp-list-table td:not(.ztds-action-cell), .wpforms-entry-field-value, .flamingo-message-content, .elementor-submission-fields');
        
        candidates.forEach(function(el) {
            if (el.dataset.ztdsScanned) return;
            el.dataset.ztdsScanned = 'true';

            if (tokenRegex.test(el.textContent)) {
                // Find associated payload in same row, form container, or anywhere on the entry detail screen
                var row = el.closest('tr') || el.closest('.wpforms-entry-field') || el.parentNode;
                var actionCell = row ? row.querySelector('td.ztds-action-cell') : null;
                var payloadHolder = row ? row.querySelector('[data-ztds-payload], input[name*="_ztds_vault"]') : null;
                var rawPayload = payloadHolder ? (payloadHolder.dataset.ztdsPayload || payloadHolder.value) : '';
                var isMultiRowTable = Boolean(el.closest('.wp-list-table tbody'));
                if (!rawPayload && !isMultiRowTable) {
                    var globalHolder = document.querySelector('[data-ztds-payload], input[name*="_ztds_vault"]');
                    if (globalHolder) {
                        rawPayload = globalHolder.dataset.ztdsPayload || globalHolder.value || '';
                    }
                }
                if (!rawPayload && !isMultiRowTable && document.body) {
                    var bodyMatch = document.body.textContent.match(/(?:ztds_v3_gcm:[A-Za-z0-9_-]+:[A-Za-z0-9_-]+|ztds_v2_adm:[0-9a-zA-Z]+:[0-9a-fA-F]+:[A-Za-z0-9+/=]+|ztds_v1_(?:gcm|kxor|sync|cf7|b64|plain):[A-Za-z0-9+/:=]+)/);
                    if (bodyMatch) {
                        rawPayload = bodyMatch[0];
                    }
                }
                if (!rawPayload) return;

                var btn = document.createElement('button');
                btn.type = 'button';
                btn.className = 'button button-secondary ztds-reveal-btn';
                btn.style.cssText = actionCell
                    ? 'font-size:12px;padding:4px 12px;min-height:32px;line-height:1.4;font-weight:600;border-radius:6px;width:100%;text-align:center;'
                    : 'margin-left:8px;font-size:11px;padding:2px 8px;height:auto;line-height:1.6;vertical-align:middle;border-radius:5px;';
                btn.textContent = 'Reveal Real Data';

                btn.addEventListener('click', async function(e) {
                    e.preventDefault();
                    if (btn.dataset.ztdsState === 'revealed') {
                        restoreTokensInElement(el);
                        btn.dataset.ztdsState = 'masked';
                        btn.textContent = 'Reveal Real Data';
                        btn.style.color = '';
                        btn.style.borderColor = '';
                        btn.style.background = '';
                        return;
                    }

                    btn.disabled = true;
                    btn.textContent = 'Decrypting...';

                    var storedKey = '';
                    try {
                        var storageKey = adminConfig.adminKeyStorageKey || 'ztds_admin_private_key';
                        storedKey = (window.sessionStorage && window.sessionStorage.getItem(storageKey)) || (window.localStorage && window.localStorage.getItem(storageKey)) || '';
                    } catch (_) {}

                    var tokenMap = await decryptPayload(rawPayload, storedKey);
                    btn.disabled = false;
                    if (tokenMap && Object.keys(tokenMap).length > 0) {
                        applyTokenMapToElement(el, tokenMap);
                        btn.dataset.ztdsState = 'revealed';
                        btn.textContent = 'Hide Details Again';
                        btn.style.color = '#0369a1';
                        btn.style.borderColor = '#7dd3fc';
                        btn.style.background = '#f0f9ff';
                    } else {
                        btn.textContent = 'Unlock Failed';
                        btn.title = 'Could not unlock with this site vault key. Open the 1-Tap Staff Card or verify the submission came from this site.';
                        btn.style.color = '#b91c1c';
                    }
                });

                if (actionCell) {
                    var existingStaffLink = actionCell.querySelector('.ztds-staff-card-link');
                    actionCell.innerHTML = '';
                    actionCell.appendChild(btn);
                    if (existingStaffLink) {
                        actionCell.appendChild(existingStaffLink);
                    }
                } else {
                    el.appendChild(document.createTextNode(' '));
                    el.appendChild(btn);
                }
            }
        });
    }

    function bindAdminConsoleControls() {
        var revealAllBtn = document.getElementById('ztds_reveal_all_btn');
        if (revealAllBtn && !revealAllBtn.dataset.ztdsBound) {
            revealAllBtn.dataset.ztdsBound = 'true';
            revealAllBtn.addEventListener('click', function() {
                var btns = Array.from(document.querySelectorAll('#ztds-encrypted-inbox .ztds-reveal-btn'));
                var allRevealed = btns.length > 0 && btns.every(function(b) { return b.dataset.ztdsState === 'revealed'; });
                btns.forEach(function(b) {
                    if (!b.disabled) {
                        if (allRevealed && b.dataset.ztdsState === 'revealed') {
                            b.click();
                        } else if (!allRevealed && b.dataset.ztdsState !== 'revealed') {
                            b.click();
                        }
                    }
                });
                setTimeout(function() {
                    var nowAllRevealed = btns.length > 0 && btns.every(function(b) { return b.dataset.ztdsState === 'revealed'; });
                    revealAllBtn.textContent = nowAllRevealed ? 'Hide All Again' : 'Reveal All on Screen';
                }, 120);
            });
        }

        var sampleBtn = document.getElementById('ztds_load_sample_btn');
        if (sampleBtn && !sampleBtn.dataset.ztdsBound) {
            sampleBtn.dataset.ztdsBound = 'true';
            sampleBtn.addEventListener('click', function() {
                var el = document.getElementById('ztds_manual_decrypt_input');
                if (!el) return;
                var sp = sampleBtn.getAttribute('data-sample-payload') || '';
                el.value = 'From: [NAME_1] <email-1@ztds-redacted.org>\nSubject: Patient Intake Inquiry\n\nHi team, please call me at [PHONE_1]. My SSN is [SSN_1].\n\n---\n[PrivacyScrubber ZTDS Guard — Encrypted Dual-Envelope Vault]\nVault Payload: ' + sp;
            });
        }

        var decryptBtn = document.getElementById('ztds_manual_decrypt_btn');
        if (decryptBtn && !decryptBtn.dataset.ztdsBound) {
            decryptBtn.dataset.ztdsBound = 'true';
            decryptBtn.addEventListener('click', async function() {
                var el = document.getElementById('ztds_manual_decrypt_input');
                var out = document.getElementById('ztds_manual_decrypt_output');
                var copyBtn = document.getElementById('ztds_manual_copy_btn');
                if (!el || !out) return;
                var txt = el.value || '';
                var m = txt.match(/(?:ztds_v3_gcm:[A-Za-z0-9_-]+:[A-Za-z0-9_-]+|ztds_v2_adm:[0-9a-zA-Z]+:[0-9a-fA-F]+:[A-Za-z0-9+/=]+|ztds_v1_(?:gcm|kxor|sync|cf7|b64|plain):[A-Za-z0-9+/:=]+)/);
                if (!m) {
                    out.style.display = 'block';
                    out.style.borderColor = '#ef4444';
                    out.textContent = 'No encrypted vault block found in pasted text. Click "Load Sample Encrypted Email" above to test.';
                    return;
                }
                var map = await decryptPayload(m[0]);
                if (!map) {
                    out.style.display = 'block';
                    out.style.borderColor = '#ef4444';
                    out.textContent = 'Could not unlock this entry. Confirm you pasted the full Vault Payload from an email generated by this WordPress site.';
                    return;
                }
                var res = txt.replace(/\n*---\n\[PrivacyScrubber ZTDS(?:™)? Guard[\s\S]*$/, '').replace(/Vault Payload:\s*\S+/g, '').trim();
                var keys = Object.keys(map).filter(function(k) {
                    return k.length > 0 && typeof map[k] === 'string';
                }).sort(function(a, b) {
                    return b.length - a.length;
                });
                if (keys.length > 0) {
                    var re = new RegExp(keys.map(escapeRegex).join('|'), 'g');
                    res = res.replace(re, function(matched) {
                        return Object.prototype.hasOwnProperty.call(map, matched) ? map[matched] : matched;
                    });
                }
                out.style.display = 'block';
                out.style.borderColor = '#10b981';
                out.textContent = res;
                if (copyBtn) copyBtn.style.display = 'inline-block';
            });
        }

        var copyBtn = document.getElementById('ztds_manual_copy_btn');
        if (copyBtn && !copyBtn.dataset.ztdsBound) {
            copyBtn.dataset.ztdsBound = 'true';
            copyBtn.addEventListener('click', function() {
                var out = document.getElementById('ztds_manual_decrypt_output');
                if (!out || !navigator.clipboard) return;
                navigator.clipboard.writeText(out.textContent || '').then(function() {
                    var orig = copyBtn.textContent;
                    copyBtn.textContent = 'Copied to Clipboard!';
                    setTimeout(function() { copyBtn.textContent = orig; }, 1600);
                });
            });
        }

        var clearBtn = document.getElementById('ztds_manual_clear_btn');
        if (clearBtn && !clearBtn.dataset.ztdsBound) {
            clearBtn.dataset.ztdsBound = 'true';
            clearBtn.addEventListener('click', function() {
                var el = document.getElementById('ztds_manual_decrypt_input');
                var out = document.getElementById('ztds_manual_decrypt_output');
                var copyBtnEl = document.getElementById('ztds_manual_copy_btn');
                if (el) el.value = '';
                if (out) {
                    out.style.display = 'none';
                    out.textContent = '';
                }
                if (copyBtnEl) copyBtnEl.style.display = 'none';
            });
        }
    }

    function initAdmin() {
        scanAndEnhanceEntries();
        bindAdminConsoleControls();
    }

    // Run on load and whenever DOM updates
    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', initAdmin);
    } else {
        initAdmin();
    }

    window.ZTDSAdmin = {
        decryptPayload: decryptPayload,
        scanAndEnhanceEntries: scanAndEnhanceEntries
    };

})(window, document);
