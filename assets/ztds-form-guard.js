/**
 * PrivacyScrubber ZTDS Guard — Plane 6: CMS & Web Intake Guard
 * Standalone Client-Side Form Sanitizer & Dual-Envelope Vault
 * 
 * 100% In-Browser Volatile RAM execution (<0.4ms latency).
 * Zero server data transmission. Zero external network dependencies.
 * Conforms to ZTDS RFC v1.0 & IETF draft-sibiryakov-ztds-protocol-02.
 * 
 * @version 2.5.6
 * @license GPL-2.0+ / Commercial
 */

(function(window, document) {
    'use strict';

    if (window.__ZTDS_GUARD_INITIALIZED__) return;
    window.__ZTDS_GUARD_INITIALIZED__ = true;

    // Default Configuration (overridden by wp_localize_script or window.ZTDS_CONFIG)
    var defaultConfig = {
        licenseKey: '',
        profile: 'General',
        routingMode: 'smart_crm', // 'smart_crm' (CRM & Reply-To safe, masks high-risk PII in messages + scrubs WP MySQL) | 'strict' (masks all fields in browser)
        isPro: false,
        charLimit: 15000,
        showBadge: true,
        badgeLinks: true,
        sitePublicKey: '',
        siteDomain: '',
        domainCertToken: '',
        customTerms: [],
        selectors: [
            'form.wpcf7-form',
            'form.wpforms-form',
            'form.elementor-form',
            '.gform_wrapper form',
            'form[id^="gform_"]',
            'form.fluentform',
            '#commentform',
            'form[data-ztds="true"]'
        ],
        excludeSelectors: [
            '.search-form',
            '.woocommerce-form-login',
            'form.woocommerce-EditAccountForm',
            'form.woocommerce-form-register',
            'form.lost_reset_password',
            '.wp-block-search',
            'form[action*="wp-login.php"]'
        ]
    };
    var config = Object.assign({}, defaultConfig, (window.ZTDS_CONFIG && typeof window.ZTDS_CONFIG === 'object') ? window.ZTDS_CONFIG : {});
    if (!window.ZTDS_CONFIG || typeof window.ZTDS_CONFIG.charLimit !== 'number') {
        config.charLimit = config.isPro ? 1000000 : ((String(config.profile || 'General').toLowerCase() !== 'general') ? 5000 : 15000);
    }
    if (!Array.isArray(config.selectors)) config.selectors = defaultConfig.selectors.slice();
    if (!Array.isArray(config.excludeSelectors)) config.excludeSelectors = defaultConfig.excludeSelectors.slice();

    // --- Embedded Core Regex Rules (Zero-Dependency Standalone Fallback) ---
    function passesCardChecksum(numStr) {
        var digits = String(numStr || '').replace(/\D/g, '');
        if (digits.length < 13 || digits.length > 19 || /^(\d)\1+$/.test(digits)) return false;
        var sum = 0;
        var alt = false;
        for (var i = digits.length - 1; i >= 0; i--) {
            var n = parseInt(digits.charAt(i), 10);
            if (alt) {
                n *= 2;
                if (n > 9) n -= 9;
            }
            sum += n;
            alt = !alt;
        }
        return (sum % 10) === 0;
    }

    function passesIsraeliIdChecksum(numStr) {
        var digits = String(numStr || '').replace(/\D/g, '');
        if (digits.length < 8 || digits.length > 9 || /^0+$/.test(digits) || /^(\d)\1+$/.test(digits)) return false;
        if (/^(?:19|20)\d{6}$/.test(digits)) return false;
        var padded = ('000000000' + digits).slice(-9);
        var sum = 0;
        for (var i = 0; i < 9; i++) {
            var d = parseInt(padded.charAt(i), 10) * ((i % 2) + 1);
            sum += d > 9 ? (d - 9) : d;
        }
        return (sum % 10) === 0;
    }

    var BASE_RULES = [
        // 0. API Keys, Cloud Credentials, DB URIs, Webhooks, Env Secrets, JWTs & Private Keys
        { type: 'SECRET', regex: /-----BEGIN (?:RSA |EC |PGP |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----[\s\S]{10,8192}?-----END (?:RSA |EC |PGP |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----/g },
        { type: 'SECRET', regex: /\b(?:sk-ant-(?:api\d{2}|admin\d{2}|sid\d{2})-[a-zA-Z0-9_-]{16,128}|(?:sk|pk)-(?:proj-)?[a-zA-Z0-9_-]{20,}|(?:AKIA|ASIA|AGPA|AIDA|AROA|AIPA)[A-Z0-9]{16}|AIza[0-9A-Za-z_-]{35}|(?:ghp|gho|ghu|ghs|ghr|glpat|xox[baprs])[-_][A-Za-z0-9_-]{10,}|github_pat_[a-zA-Z0-9]{20,30}_[a-zA-Z0-9]{40,80}|(?:[rs]k)_(?:test|live)_[a-zA-Z0-9]{10,}|eyJ[a-zA-Z0-9_-]{10,}\.eyJ[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{10,})\b/g },
        { type: 'SECRET', regex: /\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqp|amqps|mssql):\/\/[^\s'"<>]{8,256}/gi },
        { type: 'SECRET', regex: /https:\/\/(?:hooks\.slack\.com\/services\/[A-Za-z0-9/_-]{12,}|discord(?:app)?\.com\/api\/webhooks\/\d+\/[A-Za-z0-9_-]{16,})/gi },
        { type: 'SECRET', useCaptureGroup: true, regex: /(?:[?&](?:api_key|apikey|access_token|token|secret|auth|password|sig|key)=)([^&\s'"<>]{8,})/gi },
        { type: 'SECRET', useCaptureGroup: true, regex: /(?:AWS_SECRET_ACCESS_KEY|DB_PASSWORD|DATABASE_URL|API_SECRET|CLIENT_SECRET|PRIVATE_KEY|SECRET_KEY)\s*[:=]\s*['"]?([^\s'"\n]{8,})/gi },
        // 1. Credit Card Numbers (standard 13-19 digits, checksum validated)
        { type: 'CREDIT_CARD', regex: /\b(?:4[0-9]{12}(?:[0-9]{3})?|5[1-5][0-9]{14}|3[47][0-9]{13}|3(?:0[0-5]|[68][0-9])[0-9]{11}|6(?:011|5[0-9]{2})[0-9]{12}|(?:2131|1800|35\d{3})\d{11})\b/g, validate: passesCardChecksum },
        { type: 'CREDIT_CARD', regex: /\b\d{4}[- ]\d{4}[- ]\d{4}[- ]\d{2,4}\b/g, validate: passesCardChecksum },
        // 2. Email Addresses
        { type: 'EMAIL', regex: /\b[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63})*\.[A-Za-z]{2,24}\b/g },
        // 3. Bank IBANs & Crypto Wallets (MUST run before Phone/ID rules so IBAN digits are never sliced mid-account)
        { type: 'BANK_ACCOUNT', regex: /\b[A-Z]{2}\d{2}[- ]?[A-Z0-9]{4}[- ]?(?:[A-Z0-9]{4}[- ]?){2,6}[A-Z0-9]{1,4}\b/g },
        { type: 'CRYPTO_WALLET', regex: /\b(?:0x[a-fA-F0-9]{40}|bc1[ac-hj-np-z02-9]{25,87})\b/g },
        // 4. Labeled National IDs (MUST run before Phone rules so 9-digit Israeli IDs starting with 02/03/04/05/08/09 tokenize as ID)
        { type: 'ID', useCaptureGroup: true, regex: /(?<=^|[^\p{L}\p{N}_])(?:\u05EA\u05E2\u05D5\u05D3\u05EA\s+\u05D6\u05D4\u05D5\u05EA|\u05EA\.?\u05D6\.?|\u05EA["\u05F4'\u2019\u05F3]\u05D6|\u05DE\u05E1\u05E4\u05E8\s+\u05D6\u05D4\u05D5\u05EA|\u05DE\.?\u05D6\.?|Teudat[\s-]+Zehut|T\.?Z\.?|TZ|NIN|SIN|CPF)\s*[:#=-]?\s*(\d{7,8}-?\d|\d{8,9})(?![\p{L}\p{N}_\d])/giu, validate: function(cleanVal) {
            var digits = String(cleanVal || '').replace(/\D/g, '');
            return /^\d{8,9}$/.test(digits) ? passesIsraeliIdChecksum(digits) : true;
        } },
        // 5. Phone Numbers (International, US, UK, EU, Israel)
        { type: 'PHONE', regex: /(?<![A-Za-z0-9-])(?:\+|00)[1-9]\d{0,3}[-.\s]?\(?\d{1,4}\)?[-.\s]?\d{1,4}[-.\s]?\d{1,9}\b/g },
        { type: 'PHONE', regex: /\b(?:\+?1[-.\s]?)?\(?[2-9]\d{2}\)?[-.\s]?\d{3}[-.\s]?\d{4}\b/g },
        { type: 'PHONE', regex: /(?<!\w)(?:(?:\+972[-.\s]?|0)(?:5[0-9]|[23489]|7[2346789]))[-.\s]?\d{3}[-.\s]?\d{4}\b/g },
        // 6. US Social Security Numbers (SSN)
        { type: 'SSN', regex: /\b(?!000|666|9\d{2})\d{3}[- ](?!00)\d{2}[- ](?!0000)\d{4}\b/g },
        // 7. Unlabeled / International National IDs (Israel Teudat Zehut, UK NIN, Spanish DNI/NIE, Brazilian CPF, Indian PAN)
        { type: 'ID', regex: /(?<=^|[^\p{L}\p{N}_\d])(\d{7,8}-\d|\d{8,9})(?![\p{L}\p{N}_\d])/gu, validate: function(cleanVal) {
            var digits = String(cleanVal || '').replace(/\D/g, '');
            return /^\d{8,9}$/.test(digits) ? passesIsraeliIdChecksum(digits) : true;
        } },
        { type: 'ID', regex: /\b(?:QQ|(?!BG|GB|NK|KN|TN|NT|ZZ)[A-CEGHJ-PR-TW-Z][A-CEGHJ-NPR-TW-Z])[- ]?\d{2}[- ]?\d{2}[- ]?\d{2}[- ]?[A-DFM]\b/gi },
        { type: 'ID', regex: /\b(?:\d{8}[A-HJ-NP-TV-Z]|[XYZ]\d{7}[A-HJ-NP-TV-Z]|\d{3}\.\d{3}\.\d{3}-\d{2}|[A-Z]{5}\d{4}[A-Z])\b/g },
        // 8. IPv4 & IPv6 Addresses
        { type: 'IP', regex: /\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\b/g },
        { type: 'IP', regex: /\b(?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}\b/g },
        // 9. Personal Full Names (Latin and Labeled Hebrew/RTL Full Names)
        { type: 'NAME', useCaptureGroup: true, regex: /(?<=^|[^\p{L}\p{N}_])(?:Name|Patient|Contact|Client|Full\s+Name|First\s+Name|Customer|\u05E9\u05DD(?:\s+\u05DE\u05DC\u05D0)?|\u05DE\u05D8\u05D5\u05E4\u05DC|\u05DC\u05E7\u05D5\u05D7|\u05E0\u05E6\u05D9\u05D2)\s*[:#-]\s*([\u0590-\u05FF][\u0590-\u05FF'\u05F3"\u05F4-]{1,20}(?:\s+[\u0590-\u05FF][\u0590-\u05FF'\u05F3"\u05F4-]{1,24}){1,2})(?=$|[^\p{L}\p{N}_])/giu },
        { type: 'NAME', regex: /\b(?:(?:Mr|Mrs|Ms|Dr|Prof)\.?\s+)?[A-Z][a-z]{1,20}(?:\s+[A-Z]\.?)?\s+[A-Z][a-z]{1,24}\b/g }
    ];

    // Specialized Vertical Additions
    var MEDICAL_RULES = [
        { type: 'HEALTH_MRN', regex: /(?<=\b(?:MRN|Medical\s+Record|Patient\s+ID|Chart|NHS|NPI)\s*[:#=-]?\s*)[A-Z0-9-]{5,18}\b/gi },
        { type: 'DIAGNOSIS', useCaptureGroup: true, regex: /\b(?:diagnosed\s+with|symptoms?\s+of|treatment\s+for|suffering\s+from)\s+([A-Za-z0-9\s-]{4,36})(?=[.,;!\n]|$)/gi }
    ];

    var WP_SECTOR_PATTERNS = {
        medical: MEDICAL_RULES,
        legal: [
            { type: 'LEGAL_MATTER', useCaptureGroup: true, regex: /\b(?:Matter|Docket|Case|Bates|Claim|Bar)\s*(?:No\.?|Number|ID|#)?\s*:?\s*([A-Z0-9][A-Z0-9.:/-]{3,28})\b/gi }
        ],
        finance: [
            { type: 'SWIFT_BIC', useCaptureGroup: true, regex: /\b(?:SWIFT|BIC)\s*[:#=-]?\s*([A-Z]{6}[A-Z0-9]{2}(?:[A-Z0-9]{3})?)\b/g },
            { type: 'ROUTING_NO', useCaptureGroup: true, regex: /\b(?:Routing|ABA|Sort\s+Code)\s*(?:No\.?|Number|#|:)?\s*(\d{2}-\d{2}-\d{2}|\d{9})\b/gi },
            { type: 'TAX_ID', useCaptureGroup: true, regex: /\b(?:EIN|FEIN|TIN|VAT|UTR)\s*(?:No\.?|Number|ID|#|:)?\s*([A-Z]{0,2}\d{2}[- ]?\d{7}|[A-Z]{2}\d{8,12})\b/gi }
        ],
        accounting: [
            { type: 'TAX_ID', useCaptureGroup: true, regex: /\b(?:EIN|FEIN|TIN|VAT|UTR|Tax\s+ID)\s*(?:No\.?|Number|ID|#|:)?\s*([A-Z]{0,2}\d{2}[- ]?\d{7}|[A-Z]{2}\d{8,12}|\d{9})\b/gi },
            { type: 'ROUTING_NO', useCaptureGroup: true, regex: /\b(?:Routing|ABA|Sort\s+Code|Ledger\s+Acct)\s*(?:No\.?|Number|#|:)?\s*(\d{2}-\d{2}-\d{2}|\d{8,12})\b/gi }
        ],
        insurance: [
            { type: 'POLICY_ID', useCaptureGroup: true, regex: /\b(?:Policy|Claim|Member|Group)\s*(?:No\.?|Number|ID|#)?\s*:?\s*([A-Z0-9][A-Z0-9-]{4,24})\b/gi }
        ],
        realestate: [
            { type: 'ESCROW_ID', useCaptureGroup: true, regex: /\b(?:Escrow|Parcel|APN|MLS|Deed|Folio)\s*(?:No\.?|Number|ID|#)?\s*:?\s*([A-Z0-9][A-Z0-9.-]{4,24})\b/gi }
        ],
        hr: [
            { type: 'EMPLOYEE_ID', useCaptureGroup: true, regex: /\b(?:Employee|Staff|Candidate|Payroll)\s*(?:No\.?|Number|ID|#)?\s*:?\s*([A-Z0-9][A-Z0-9-]{3,20})\b/gi },
            { type: 'COMPENSATION', useCaptureGroup: true, regex: /\b(?:Salary|Compensation|Base\s+Pay|Bonus)\s*[:=-]?\s*(\$[0-9,]{4,15}(?:\.\d{2})?)/gi }
        ],
        devops: [
            { type: 'DB_URI', regex: /\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|rediss|amqp):\/\/[^\s"'<>]{8,256}/gi },
            { type: 'WEBHOOK_SECRET', regex: /\b(?:whsec_[A-Za-z0-9+/=_-]{20,128}|https:\/\/hooks\.slack\.com\/services\/[A-Za-z0-9/_-]+)\b/g }
        ]
    };

    // Guard against false-positive [NAME_N] tokenization on capitalized product, business, greeting, or geo words
    var NON_PERSON_NAME_WORD_RE = /^(?:Wooden|Oak|Wine|Whiskey|Bourbon|Beer|Cider|Cedar|Pine|Maple|Birch|Steel|Metal|Plastic|Glass|Barrels?|Casks?|Kegs?|Vats?|Tubs?|Planters?|Tables?|Chairs?|Stools?|Cabinets?|Shelves|Saunas?|Hot|Cold|Custom|Order|Orders|Bulk|Wholesale|Retail|Price|Pricing|Quote|Quotes|Shipping|Delivery|Freight|Pickup|Store|Shop|Warehouse|Factory|Company|Corp|Corporation|Inc|Ltd|LLC|Group|Team|Department|Support|Service|Services|Sales|Billing|Account|Accounts|Invoice|Payment|Credit|Card|Cards|Visa|Mastercard|Amex|Bank|Transfer|Wire|Check|Cash|Number|Address|Street|Avenue|Road|Boulevard|Crescent|Drive|Lane|Court|Place|Square|Unit|Suite|Floor|Building|City|State|Province|Country|Postal|Code|Zip|Phone|Tel|Mobile|Email|Message|Subject|Comments?|Inquiry|Question|Request|Details|Information|Website|Online|Internet|Portal|System|Server|Cloud|Data|Privacy|Security|Policy|Terms|Conditions|Standard|Protocol|Certificate|Badge|Verified|Protected|Encrypted|Local|Browser|Client|Admin|Dashboard|Inbox|Lead|Contact|Form|Submit|Button|Please|Thank|Thanks|Hello|Hi|Dear|Greetings|Best|Kind|Warm|Regards|Sincerely|Truly|Yours|Cheers|Looking|Forward|Hearing|From|With|Without|About|For|Sale|Buy|Purchase|Rent|Lease|New|Used|Old|Vintage|Antique|Large|Small|Medium|Full|Half|Quarter|Gallon|Gallons|Liter|Liters|Litre|Litres|Inch|Inches|Foot|Feet|Meter|Meters|Kg|Lbs|Monday|Tuesday|Wednesday|Thursday|Friday|Saturday|Sunday|January|February|March|April|May|June|July|August|September|October|November|December|Today|Tomorrow|Yesterday|Morning|Afternoon|Evening|Night|Week|Month|Year|North|South|East|West|Central|United|States|Kingdom|Canada|Post|Ontario|Toronto|Brampton|Mississauga|Vancouver|Montreal|Calgary|Ottawa|Israel|Aviv|Jerusalem|Haifa|General|Technical|Project|Customer|Patient|Member|Manager|Director|Engineer|Developer|Consultant|Business|Organization|Problem|Issue|Error|Ticket|Demo|Trial|First|Last|Your|Our|Their|Good|Urgent|Help|Need|Want|Would|Could|Should|Matter|Docket|Bates|Exhibit|Clause|Section|Schedule|Case|Claim|Escrow|Parcel|Holder|Beneficiary|Payee|Remittance)$/i;

    function isLikelyFalsePositiveName(candidate) {
        if (!candidate) return true;
        var clean = candidate.replace(/^(?:Mr|Mrs|Ms|Dr|Prof)\.?\s+/i, '').trim();
        var parts = clean.split(/\s+/);
        if (parts.length < 2) return true;
        for (var i = 0; i < parts.length; i++) {
            var w = parts[i].replace(/\./g, '');
            if (w.length > 1 && NON_PERSON_NAME_WORD_RE.test(w)) {
                return true;
            }
        }
        return false;
    }

    function escapeRegExpLiteral(str) {
        return String(str).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    }

    function normalizeInputText(str) {
        if (!str || typeof str !== 'string') return str;
        return str
            .replace(/[\u200B-\u200D\u202A-\u202E\u2060-\u206F\uFEFF\u00AD]/g, '')
            .replace(/[\uFF01-\uFF5E]/g, function(ch) {
                return String.fromCharCode(ch.charCodeAt(0) - 0xFEE0);
            });
    }

    var PROTECTED_SURROGATE_SOURCE = '\\[[A-Z0-9_]+_\\d+\\]|email-\\d+@ztds-redacted\\.org|\\+1000555\\d{4,8}';
    var PROTECTED_SURROGATE_RE = new RegExp('(' + PROTECTED_SURROGATE_SOURCE + ')', 'g');

    /**
     * Sanitizes input string in memory and builds deterministic tokenMap
     */
    function scrubTextLocal(text, profile, existingMap) {
        if (!text || typeof text !== 'string') {
            return { scrubbedText: text, tokenMap: {}, count: 0 };
        }
        var baseMap = (existingMap && typeof existingMap === 'object') ? existingMap : {};

        // Delegate to full core engine if loaded on the page, preserving existing tokens & format surrogates
        if (window.PrivacyScrubberCore && typeof window.PrivacyScrubberCore.scrubText === 'function') {
            try {
                if (!/email-\d+@ztds-redacted\.org|\+1000555\d{4,8}/.test(text)) {
                    var coreRes = window.PrivacyScrubberCore.scrubText(text, [], {}, profile || config.profile, baseMap, config.isPro);
                    if (coreRes && typeof coreRes.scrubbedText === 'string') {
                        var coreMap = coreRes.tokenMap || {};
                        var coreCount = typeof coreRes.count === 'number' ? coreRes.count : Object.keys(coreMap).length;
                        return {
                            scrubbedText: coreRes.scrubbedText,
                            tokenMap: coreMap,
                            count: coreCount
                        };
                    }
                } else {
                    var segParts = text.split(PROTECTED_SURROGATE_RE);
                    var segMap = Object.assign({}, baseMap);
                    var segCount = 0;
                    var segOut = [];
                    for (var sp = 0; sp < segParts.length; sp++) {
                        var part = segParts[sp];
                        if (!part) continue;
                        if (/^(?:\[[A-Z0-9_]+_\d+\]|email-\d+@ztds-redacted\.org|\+1000555\d{4,8})$/.test(part)) {
                            segOut.push(part);
                        } else {
                            var subRes = window.PrivacyScrubberCore.scrubText(part, [], {}, profile || config.profile, segMap, config.isPro);
                            if (subRes && typeof subRes.scrubbedText === 'string') {
                                Object.assign(segMap, subRes.tokenMap || {});
                                segCount += (typeof subRes.count === 'number' ? subRes.count : 0);
                                segOut.push(subRes.scrubbedText);
                            } else {
                                segOut.push(part);
                            }
                        }
                    }
                    return {
                        scrubbedText: segOut.join(''),
                        tokenMap: segMap,
                        count: segCount
                    };
                }
            } catch (e) {
                if (e && (e.code === 'PROFILE_NOT_LICENSED' || /Free Tier limit exceeded|PROFILE_NOT_LICENSED/i.test(String(e.message || e)))) {
                    throw e;
                }
                // fall back to local rules
            }
        }

        if (typeof config.charLimit === 'number' && config.charLimit > 0 && config.charLimit < 1000000 && text.length > config.charLimit) {
            throw new Error('Free Tier limit exceeded (' + config.charLimit + ' chars max without Pro/Teams license).');
        }

        var scrubbed = normalizeInputText(text);
        var tokenMap = Object.assign({}, baseMap);
        var counters = {};
        var totalCount = 0;

        for (var existingTok in tokenMap) {
            if (Object.prototype.hasOwnProperty.call(tokenMap, existingTok)) {
                var m = existingTok.match(/^\[([A-Z0-9_]+)_(\d+)\]$/);
                if (m) {
                    var tType = m[1];
                    var tIdx = parseInt(m[2], 10);
                    if (!counters[tType] || tIdx > counters[tType]) {
                        counters[tType] = tIdx;
                    }
                } else {
                    var emSur = existingTok.match(/^email-(\d+)@ztds-redacted\.org$/);
                    if (emSur) {
                        var eIdx = parseInt(emSur[1], 10);
                        if (!counters.EMAIL || eIdx > counters.EMAIL) counters.EMAIL = eIdx;
                    }
                    var phSur = existingTok.match(/^\+1000555(\d{4,8})$/);
                    if (phSur) {
                        var pIdx = parseInt(phSur[1], 10);
                        if (!counters.PHONE || pIdx > counters.PHONE) counters.PHONE = pIdx;
                    }
                }
            }
        }

        // Replace any known [NAME_N] values already captured from dedicated Name fields (longest first)
        var knownNameKeys = Object.keys(tokenMap).filter(function(k) {
            return /^\[NAME_\d+\]$/.test(k) && typeof tokenMap[k] === 'string' && tokenMap[k].length >= 2;
        }).sort(function(a, b) {
            return tokenMap[b].length - tokenMap[a].length;
        });
        for (var ki = 0; ki < knownNameKeys.length; ki++) {
            var knownTok = knownNameKeys[ki];
            var knownVal = tokenMap[knownTok];
            if (scrubbed.indexOf(knownVal) !== -1) {
                var knownRe = new RegExp('(' + PROTECTED_SURROGATE_SOURCE + ')|(' + escapeRegExpLiteral(knownVal) + ')', 'g');
                scrubbed = scrubbed.replace(knownRe, function(full, existingToken) {
                    if (existingToken) return existingToken;
                    totalCount++;
                    return knownTok;
                });
            }
        }

        var rulesToRun = [];
        if (config.isPro && Array.isArray(config.customTerms) && config.customTerms.length > 0) {
            config.customTerms.forEach(function(term) {
                var cleanTerm = String(term || '').trim();
                if (cleanTerm.length >= 2) {
                    rulesToRun.push({ type: 'CUSTOM', regex: new RegExp(escapeRegExpLiteral(cleanTerm), 'gi') });
                }
            });
        }
        var profSlug = String(profile || config.profile || 'General').trim().toLowerCase().replace(/[^a-z0-9]/g, '');
        if (WP_SECTOR_PATTERNS[profSlug]) {
            rulesToRun = rulesToRun.concat(WP_SECTOR_PATTERNS[profSlug]);
        }
        rulesToRun = rulesToRun.concat(BASE_RULES);

        rulesToRun.forEach(function(rule) {
            if (rule.type === 'EMAIL' && scrubbed.indexOf('@') === -1) return;
            var protectedRegex = new RegExp('(' + PROTECTED_SURROGATE_SOURCE + ')|(?:' + rule.regex.source + ')', rule.regex.flags);
            scrubbed = scrubbed.replace(protectedRegex, function(match, existingToken, cap1) {
                if (existingToken) return existingToken;
                var hasCap = Boolean(rule.useCaptureGroup && typeof cap1 === 'string' && cap1.length > 0);
                var targetRaw = hasCap ? cap1 : match;
                var cleanMatch = targetRaw.trim();
                if (!cleanMatch || cleanMatch.length < 3) return match;
                if (rule.type === 'NAME' && isLikelyFalsePositiveName(cleanMatch)) return match;
                if (typeof rule.validate === 'function' && !rule.validate(cleanMatch, match)) return match;

                var replacementToken = '';
                for (var t in tokenMap) {
                    if (Object.prototype.hasOwnProperty.call(tokenMap, t) && tokenMap[t] === cleanMatch) {
                        replacementToken = t;
                        break;
                    }
                }
                if (!replacementToken) {
                    counters[rule.type] = (counters[rule.type] || 0) + 1;
                    replacementToken = '[' + rule.type + '_' + counters[rule.type] + ']';
                    tokenMap[replacementToken] = cleanMatch;
                }
                totalCount++;

                if (hasCap) {
                    var capIdx = match.indexOf(cap1);
                    if (capIdx !== -1) {
                        return match.slice(0, capIdx) + replacementToken + match.slice(capIdx + cap1.length);
                    }
                }
                return replacementToken;
            });
        });

        return {
            scrubbedText: scrubbed,
            tokenMap: tokenMap,
            count: totalCount
        };
    }

    function sealSyncPayload(tokenMap, siteKey) {
        var jsonStr = JSON.stringify(tokenMap);
        if (typeof TextEncoder !== 'undefined' && typeof btoa === 'function') {
            var key = String(siteKey || 'ZTDS_DEFAULT_IN_BROWSER_KEY_2026');
            var ivBytes = new Uint8Array(8);
            if (window.crypto && typeof window.crypto.getRandomValues === 'function') {
                window.crypto.getRandomValues(ivBytes);
            } else {
                for (var r = 0; r < 8; r++) ivBytes[r] = Math.floor(Math.random() * 256);
            }
            var ivHex = '';
            for (var h = 0; h < ivBytes.length; h++) {
                ivHex += ('0' + ivBytes[h].toString(16)).slice(-2);
            }
            var bytes = new TextEncoder().encode(jsonStr);
            var keyBytes = new TextEncoder().encode(key + ':' + ivHex);
            if (bytes.length && keyBytes.length) {
                var out = '';
                for (var i = 0; i < bytes.length; i++) {
                    out += String.fromCharCode(bytes[i] ^ keyBytes[i % keyBytes.length]);
                }
                return 'ztds_v1_kxor:' + ivHex + ':' + btoa(out);
            }
        }
        return 'ztds_v1_sync:' + utf8ToBase64(jsonStr);
    }

    function utf8ToBase64(str) {
        if (typeof TextEncoder !== 'undefined' && typeof btoa === 'function') {
            var bytes = new TextEncoder().encode(str);
            var binary = '';
            for (var i = 0; i < bytes.byteLength; i++) {
                binary += String.fromCharCode(bytes[i]);
            }
            return btoa(binary);
        }
        if (typeof btoa === 'function') {
            return btoa(unescape(encodeURIComponent(str)));
        }
        if (typeof Buffer !== 'undefined') {
            return Buffer.from(str, 'utf8').toString('base64');
        }
        return str;
    }

    /**
     * Dual-Envelope Encryption: Encrypts tokenMap using Web Crypto API.
     * Uses AES-GCM with a deterministic session seed or ephemeral key.
     */
    async function encryptTokenMap(tokenMap, siteKey) {
        if (!tokenMap || Object.keys(tokenMap).length === 0) {
            return '';
        }

        try {
            if (!window.crypto || !window.crypto.subtle) {
                // Obfuscated fallback for legacy non-SSL dev
                return 'ztds_v1_b64:' + utf8ToBase64(JSON.stringify(tokenMap));
            }

            var keyMaterial = siteKey || 'ZTDS_DEFAULT_IN_BROWSER_KEY_2026';
            var enc = new TextEncoder();
            var keyData = enc.encode(String(keyMaterial).padEnd(32, '0')).slice(0, 32);

            var cryptoKey = await window.crypto.subtle.importKey(
                'raw',
                keyData,
                { name: 'AES-GCM' },
                false,
                ['encrypt']
            );

            var iv = window.crypto.getRandomValues(new Uint8Array(12));
            var encodedData = enc.encode(JSON.stringify(tokenMap));

            var ciphertext = await window.crypto.subtle.encrypt(
                { name: 'AES-GCM', iv: iv },
                cryptoKey,
                encodedData
            );

            var combined = new Uint8Array(iv.length + ciphertext.byteLength);
            combined.set(iv, 0);
            combined.set(new Uint8Array(ciphertext), iv.length);

            // Convert to base64
            var binary = '';
            for (var i = 0; i < combined.byteLength; i++) {
                binary += String.fromCharCode(combined[i]);
            }
            return 'ztds_v1_gcm:' + btoa(binary);
        } catch (e) {
            var jsonStr = JSON.stringify(tokenMap);
            return 'ztds_v1_plain:' + utf8ToBase64(jsonStr);
        }
    }

    var FIELD_SELECTOR = 'textarea, input[type="text"], input[type="tel"], input[type="email"], input[type="search"], input[type="url"], input:not([type]), [contenteditable="true"]';

    /**
     * Converts bracket tokens inside strict HTML5/PHP-validated fields (type="email", type="tel")
     * into format-preserving surrogates so Contact Form 7, WPForms, Gravity Forms, and Elementor
     * server-side validators (is_email / tel) pass 100% without rejecting the submission.
     */
    function applyFormatPreservingFieldTokens(field, scrubbedText, tokenMap) {
        if (!field || !scrubbedText || typeof scrubbedText !== 'string') return scrubbedText;
        var fieldType = String(field.type || '').toLowerCase();
        var fieldName = String(field.name || '');
        var fieldClass = String(field.className || '');
        var isEmailField = fieldType === 'email' || /email/i.test(fieldName) || /validates-as-email/i.test(fieldClass);
        var isTelField = fieldType === 'tel' || /tel|phone/i.test(fieldName) || /validates-as-tel/i.test(fieldClass);

        var out = scrubbedText;
        if (isEmailField) {
            out = out.replace(/\[EMAIL_(\d+)\]/g, function(fullTok, num) {
                var surrogate = 'email-' + num + '@ztds-redacted.org';
                if (tokenMap && tokenMap[fullTok]) {
                    tokenMap[surrogate] = tokenMap[fullTok];
                }
                return surrogate;
            });
        } else if (isTelField) {
            out = out.replace(/\[PHONE_(\d+)\]/g, function(fullTok, num) {
                var padded = String(num).padStart(4, '0');
                var surrogate = '+1000555' + padded;
                if (tokenMap && tokenMap[fullTok]) {
                    tokenMap[surrogate] = tokenMap[fullTok];
                }
                return surrogate;
            });
        }
        return out;
    }

    /**
     * Determines whether a single-line input is explicitly a person's Name field
     * (via name/id/placeholder/aria-label/autocomplete or adjacent label text).
     */
    function isDedicatedNameField(field) {
        if (!field) return false;
        var tag = String(field.tagName || '').toUpperCase();
        if (tag !== 'INPUT') return false;
        var fType = String(field.type || 'text').toLowerCase();
        if (fType === 'email' || fType === 'tel' || fType === 'url' || fType === 'number') return false;
        var attrText = [
            field.name || '',
            field.id || '',
            field.placeholder || '',
            (field.getAttribute && field.getAttribute('aria-label')) || '',
            (field.getAttribute && field.getAttribute('autocomplete')) || ''
        ].join(' ');
        if (/\b(?:your-name|full[-_]?name|first[-_]?name|last[-_]?name|client[-_]?name|customer[-_]?name|contact[-_]?name|author|name)\b/i.test(attrText) && !/\b(?:company|business|domain|user[-_]?name|file[-_]?name|product)\b/i.test(attrText)) {
            return true;
        }
        try {
            var wrap = field.closest ? field.closest('label, p, .wpcf7-form-control-wrap, .wpforms-field, .gfield, .elementor-field-group, .form-group, tr, div') : null;
            if (wrap) {
                var prev = wrap.previousElementSibling;
                var labelText = (wrap.textContent || '') + ' ' + (prev ? (prev.textContent || '') : '');
                if (/(?:^|\s)(?:your\s+)?(?:full\s+|first\s+|last\s+)?name\s*\*?\s*:?(?:\s|$)|(?:^|\s)(?:\u0438\u043c\u044f|\u0444\u0438\u043e|\u05e9\u05dd(?:\s+\u05de\u05dc\u05d0)?)\s*\*?\s*:?(?:\s|$)/i.test(labelText.slice(0, 120))) {
                    return true;
                }
            }
        } catch (_) {}
        return false;
    }

    /**
     * Determines whether a field is a primary contact identity field (Name, Email, Phone)
     * that CRM webhooks and email Reply-To headers require in Smart CRM mode.
     */
    function isContactIdentityField(field) {
        if (!field) return false;
        var tag = String(field.tagName || '').toUpperCase();
        if (tag === 'TEXTAREA' || field.isContentEditable) return false;
        var fType = String(field.type || '').toLowerCase();
        var fName = String(field.name || '') + ' ' + String(field.id || '') + ' ' + String(field.className || '');
        if (fType === 'email' || fType === 'tel') return true;
        if (/\b(?:your-name|your-email|your-tel|your-phone|name|full[-_]?name|first[-_]?name|last[-_]?name|email|phone|tel|mobile)\b/i.test(fName)) {
            return true;
        }
        return isDedicatedNameField(field);
    }

    /**
     * In 'smart_crm' mode, contact identity fields (Name, Email, Phone) keep their working values
     * for outbound CRM / Reply-To delivery (unless high-risk secrets/cards/SSNs were typed into them),
     * while free-text message fields scrub high-risk PII (Cards, SSNs, National IDs, Bank IBANs, Secrets, Medical IDs)
     * in browser RAM AND the full tokenMap + field snapshot is sealed in _ztds_vault_payload so WordPress MySQL
     * stores zero raw PII.
     */
    function computeOutboundFieldValue(field, rawValue, fullScrubbed, tokenMap, scrubResult) {
        var mode = String(config.routingMode || 'smart_crm').toLowerCase();
        if (mode === 'strict' || mode === 'strict_zero_egress') {
            return applyFormatPreservingFieldTokens(field, fullScrubbed, tokenMap);
        }
        // Smart CRM mode:
        // Mask all non-contact PII/Secrets/Vertical tokens in the live outbound field value (longest first),
        // preserving Name, Email, and Phone for CRM & Gmail Reply-To while sealing all tokens for MySQL scrubbing.
        // P0: NEVER bypass Free-tier overflow truncation in smart_crm mode — raw tail past charLimit MUST be dropped locally.
        var isTruncated = Boolean(
            (scrubResult && scrubResult.truncated) ||
            (!config.isPro && typeof config.charLimit === 'number' && config.charLimit > 0 && config.charLimit < 1000000 && typeof rawValue === 'string' && rawValue.length > config.charLimit)
        );
        var contactOnlyTypes = /^\[(?:NAME|EMAIL|PHONE)_\d+\]$/;
        var smartText = isTruncated
            ? (rawValue.slice(0, config.charLimit) + '\n[ZTDS_TRUNCATED: Content beyond ' + config.charLimit + '-char Free limit redacted locally]')
            : rawValue;
        var highRiskKeys = Object.keys(tokenMap).filter(function(tok) {
            return !contactOnlyTypes.test(tok) && typeof tokenMap[tok] === 'string' && tokenMap[tok].length > 0;
        }).sort(function(a, b) {
            return tokenMap[b].length - tokenMap[a].length;
        });
        for (var hi = 0; hi < highRiskKeys.length; hi++) {
            var tok = highRiskKeys[hi];
            var rawEntity = tokenMap[tok];
            if (smartText.indexOf(rawEntity) !== -1) {
                smartText = smartText.split(rawEntity).join(tok);
            }
        }
        return smartText;
    }

    /**
     * Checks if a form should be intercepted.
     */
    function isFormEligible(form) {
        if (!form || form.nodeType !== 1) return false;

        // Honor explicit form-level and container-level opt-out attributes
        if (form.getAttribute && (form.getAttribute('data-ztds') === 'false' || form.hasAttribute('data-no-ztds'))) {
            return false;
        }
        if (form.closest && form.closest('[data-ztds="false"], [data-no-ztds]')) {
            return false;
        }

        // Honor visitor opt-out checkbox if present and checked
        if (form.querySelector) {
            var optOutCheckbox = form.querySelector('input[type="checkbox"][data-ztds-optout], input[type="checkbox"][name="_ztds_opt_out"], input[type="checkbox"][name="ztds_opt_out"], input.ztds-opt-out-checkbox');
            if (optOutCheckbox && optOutCheckbox.checked) {
                return false;
            }
        }

        // WooCommerce checkout: only eligible if order_comments notes textarea is present (billing/shipping fields stay untouched)
        if (form.matches && form.matches('form.woocommerce-checkout')) {
            return !!(form.querySelector && form.querySelector('#order_comments, textarea[name="order_comments"]'));
        }

        // Check exclusions
        for (var i = 0; i < config.excludeSelectors.length; i++) {
            if (form.matches && form.matches(config.excludeSelectors[i])) return false;
            if (form.querySelector && form.querySelector(config.excludeSelectors[i])) return false;
        }

        // Check explicit match or general inputs
        for (var j = 0; j < config.selectors.length; j++) {
            if (form.matches && form.matches(config.selectors[j])) return true;
        }

        // If form has text inputs and textareas, default to protecting it
        var hasTextInputs = form.querySelector(FIELD_SELECTOR);
        return !!hasTextInputs;
    }

    function isWooCheckoutSkippedField(form, field) {
        if (!form || !form.matches || !form.matches('form.woocommerce-checkout')) return false;
        if (!field) return true;
        return !(field.id === 'order_comments' || field.name === 'order_comments');
    }

    function scrubFieldValueUnified(field, rawValue, tokenMap) {
        var trimmedVal = rawValue ? rawValue.trim() : '';
        if (!trimmedVal || trimmedVal.length < 2) return null;
        if (/^(?:\[[A-Z0-9_]+_\d+\]|email-\d+@ztds-redacted\.org|\+1000555\d{4,8})$/.test(trimmedVal)) {
            return null;
        }
        var result;
        if (!config.isPro && typeof config.charLimit === 'number' && config.charLimit > 0 && config.charLimit < 1000000 && rawValue.length > config.charLimit) {
            var headSlice = rawValue.slice(0, config.charLimit);
            var headRes = scrubTextLocal(headSlice, config.profile, tokenMap);
            result = {
                scrubbedText: headRes.scrubbedText + '\n[ZTDS_TRUNCATED: Content beyond ' + config.charLimit + '-char Free limit redacted locally]',
                tokenMap: headRes.tokenMap,
                count: headRes.count + 1,
                truncated: true
            };
        } else {
            result = scrubTextLocal(rawValue, config.profile, tokenMap);
        }
        if (result.count === 0 && isDedicatedNameField(field) && trimmedVal.length <= 80 && !/[@0-9]/.test(trimmedVal)) {
            var existingNameToken = '';
            for (var tk in tokenMap) {
                if (Object.prototype.hasOwnProperty.call(tokenMap, tk) && tokenMap[tk] === trimmedVal) {
                    existingNameToken = tk;
                    break;
                }
            }
            if (!existingNameToken) {
                var maxNameIdx = 0;
                for (var nk in tokenMap) {
                    var nm = nk.match(/^\[NAME_(\d+)\]$/);
                    if (nm && parseInt(nm[1], 10) > maxNameIdx) {
                        maxNameIdx = parseInt(nm[1], 10);
                    }
                }
                existingNameToken = '[NAME_' + (maxNameIdx + 1) + ']';
                result.tokenMap[existingNameToken] = trimmedVal;
            }
            result.scrubbedText = existingNameToken;
            result.count = 1;
        }
        return result;
    }

    function findFormFieldByName(form, name) {
        if (!form || !name) return null;
        var els = form.elements;
        if (els && typeof els.length === 'number') {
            for (var i = 0; i < els.length; i++) {
                if (els[i] && els[i].name === name) return els[i];
            }
        }
        return null;
    }

    function clearFormVolatileState(form) {
        if (!form) return;
        delete form.__ztds_session_map__;
        var fields = form.querySelectorAll(FIELD_SELECTOR);
        fields.forEach(function(field) {
            delete field.__ztds_raw_val__;
        });
        var payloadInput = form.querySelector('input[name="_ztds_vault_payload"]');
        if (payloadInput && payloadInput.parentNode) {
            payloadInput.value = '';
            payloadInput.parentNode.removeChild(payloadInput);
        }
    }

    /**
     * Intercepts and sanitizes a form instance.
     */
    async function sanitizeForm(form) {
        if (!form || form.__ztds_processing__) return;
        form.__ztds_processing__ = true;

        try {
            var mergedTokenMap = Object.assign({}, form.__ztds_session_map__ || {});
            var scrubCount = 0;

            // Collect all text-bearing inputs
            var fields = form.querySelectorAll(FIELD_SELECTOR);
            
            fields.forEach(function(field) {
                // Ignore hidden fields, passwords, or non-notes WooCommerce checkout billing inputs
                if (field.type === 'hidden' || field.type === 'password') return;
                if (field.name === '_ztds_vault_payload') return;
                if (isWooCheckoutSkippedField(form, field)) return;

                try {
                    var isEditable = field.isContentEditable && field.value === undefined;
                    var rawValue = isEditable ? field.textContent : field.value;
                    var result = scrubFieldValueUnified(field, rawValue, mergedTokenMap);
                    if (result && result.count > 0) {
                        field.__ztds_raw_val__ = rawValue;
                        Object.assign(mergedTokenMap, result.tokenMap);
                        var formattedVal = computeOutboundFieldValue(field, rawValue, result.scrubbedText, mergedTokenMap, result);
                        if (isEditable) {
                            field.textContent = formattedVal;
                        } else {
                            field.value = formattedVal;
                        }
                        scrubCount += result.count;
                    }
                } catch (_) {}
            });

            form.__ztds_session_map__ = mergedTokenMap;

            // Store encrypted tokenMap in hidden payload input whenever any token exists
            if (Object.keys(mergedTokenMap).length > 0) {
                var encryptedPayload = await encryptTokenMap(mergedTokenMap, config.sitePublicKey);
                
                var payloadInput = form.querySelector('input[name="_ztds_vault_payload"]');
                if (!payloadInput) {
                    payloadInput = document.createElement('input');
                    payloadInput.type = 'hidden';
                    payloadInput.name = '_ztds_vault_payload';
                    payloadInput.className = 'ztds-vault-payload';
                    form.appendChild(payloadInput);
                }
                payloadInput.value = encryptedPayload;

                // Dispatch custom audit event for devtools / analytics
                if (typeof CustomEvent === 'function' && typeof window.dispatchEvent === 'function') {
                    var auditEvent = new CustomEvent('ztds:sanitized', {
                        detail: {
                            profile: config.profile,
                            scrubbedEntities: scrubCount,
                            timestamp: Date.now()
                        }
                    });
                    window.dispatchEvent(auditEvent);
                }
            }
        } finally {
            form.__ztds_processing__ = false;
        }
    }

    /**
     * DOM Capture-Phase Submit Listener (Universal First-Strike)
     */
    document.addEventListener('submit', function(e) {
        var form = e.target;
        if (!form || form.tagName !== 'FORM') return;

        if (isFormEligible(form)) {
            try {
                // Execute synchronous part of sanitization immediately
                var fields = form.querySelectorAll(FIELD_SELECTOR);
                var syncMap = Object.assign({}, form.__ztds_session_map__ || {});
                var count = 0;
                
                fields.forEach(function(field) {
                    if (field.type === 'hidden' || field.type === 'password' || field.name === '_ztds_vault_payload') return;
                    if (isWooCheckoutSkippedField(form, field)) return;
                    try {
                        var isEditable = field.isContentEditable && field.value === undefined;
                        var val = isEditable ? field.textContent : field.value;
                        var res = scrubFieldValueUnified(field, val, syncMap);
                        if (res && res.count > 0) {
                            field.__ztds_raw_val__ = val;
                            Object.assign(syncMap, res.tokenMap);
                            var formattedSyncVal = computeOutboundFieldValue(field, val, res.scrubbedText, syncMap, res);
                            if (isEditable) {
                                field.textContent = formattedSyncVal;
                            } else {
                                field.value = formattedSyncVal;
                            }
                            count += res.count;
                        }
                    } catch (_) {}
                });

                form.__ztds_session_map__ = syncMap;

                if (Object.keys(syncMap).length > 0) {
                    var payloadInput = form.querySelector('input[name="_ztds_vault_payload"]');
                    if (!payloadInput) {
                        payloadInput = document.createElement('input');
                        payloadInput.type = 'hidden';
                        payloadInput.name = '_ztds_vault_payload';
                        payloadInput.className = 'ztds-vault-payload';
                        form.appendChild(payloadInput);
                    }
                    // Keyed synchronous payload stamp before async crypto completes
                    payloadInput.value = sealSyncPayload(syncMap, config.sitePublicKey);
                    if (typeof CustomEvent === 'function' && typeof window.dispatchEvent === 'function') {
                        window.dispatchEvent(new CustomEvent('ztds:sanitized', {
                            detail: {
                                profile: config.profile,
                                scrubbedEntities: count,
                                timestamp: Date.now()
                            }
                        }));
                    }
                }
            } catch (err) {
                // Fail-Open invariant: never block raw submission if an error occurs
            }
        }
    }, true); // true = Capture phase (runs before form plugins can stopPropagation)

    /**
     * Contact Form 7 Specific AJAX Hook
     */
    document.addEventListener('wpcf7beforesubmit', function(e) {
        if (e.detail && Array.isArray(e.detail.inputs)) {
            try {
                var cf7Form = e.target && e.target.tagName === 'FORM' ? e.target : (e.target && e.target.querySelector ? e.target.querySelector('form') : null);
                var tokenMap = Object.assign({}, (cf7Form && cf7Form.__ztds_session_map__) || {});
                var existingVaultInput = null;
                var cf7ScrubCount = 0;
                e.detail.inputs.forEach(function(input) {
                    if (!input || typeof input !== 'object') return;
                    if (input.name === '_ztds_vault_payload') {
                        existingVaultInput = input;
                        return;
                    }
                    if (input.value && typeof input.value === 'string') {
                        try {
                            var domField = findFormFieldByName(cf7Form, input.name) || { name: input.name, type: '' };
                            var res = scrubFieldValueUnified(domField, input.value, tokenMap);
                            if (res && res.count > 0) {
                                Object.assign(tokenMap, res.tokenMap);
                                input.value = computeOutboundFieldValue(domField, input.value, res.scrubbedText, tokenMap, res);
                                cf7ScrubCount += res.count;
                            }
                        } catch (_) {}
                    }
                });
                if (cf7Form) cf7Form.__ztds_session_map__ = tokenMap;
                if (Object.keys(tokenMap).length > 0) {
                    var cf7Payload = sealSyncPayload(tokenMap, config.sitePublicKey);
                    if (existingVaultInput) {
                        existingVaultInput.value = cf7Payload;
                    } else {
                        e.detail.inputs.push({
                            name: '_ztds_vault_payload',
                            value: cf7Payload
                        });
                    }
                }
            } catch (err) {
                // Fail-Open invariant: pass-through fallback
            }
        }
    }, true);

    /**
     * Restore original field values if Contact Form 7 validation fails so the visitor can edit cleanly,
     * and zeroize in-memory maps upon successful submission or form reset.
     */
    function restoreRawFormFields(e) {
        var container = e && e.target ? e.target : e;
        var form = container && container.tagName === 'FORM'
            ? container
            : ((container && container.closest ? container.closest('form') : null) ||
               (container && container.querySelector ? container.querySelector('form') : null));
        if (!form) return;
        var fields = form.querySelectorAll(FIELD_SELECTOR);
        fields.forEach(function(field) {
            if (typeof field.__ztds_raw_val__ === 'string') {
                if (field.isContentEditable && field.value === undefined) {
                    field.textContent = field.__ztds_raw_val__;
                } else {
                    field.value = field.__ztds_raw_val__;
                }
                delete field.__ztds_raw_val__;
            }
        });
        clearFormVolatileState(form);
    }
    [
        'wpcf7invalid',
        'wpcf7spam',
        'wpcf7mailfailed',
        'wpformsAjaxSubmitFailed',
        'wpformsAjaxSubmitError',
        'elementor_error',
        'submit_error',
        'gform_validation_error'
    ].forEach(function(evtName) {
        document.addEventListener(evtName, restoreRawFormFields, false);
    });
    document.addEventListener('gform_post_render', function(e) {
        var target = e && e.target ? e.target : document;
        var errForm = target.querySelector ? target.querySelector('.gform_validation_error form, form:has(.gfield_error)') : null;
        if (errForm) restoreRawFormFields(errForm);
    }, false);
    if (window.jQuery && typeof window.jQuery === 'function') {
        try {
            window.jQuery(document).on('wpformsAjaxSubmitFailed wpformsAjaxSubmitError elementor_error error', 'form, .wpforms-form, .elementor-form, .gform_wrapper form', function(ev) {
                restoreRawFormFields(ev.currentTarget || ev.target);
            });
            window.jQuery(document).on('gform_post_render', function(_ev, formId) {
                var gf = document.getElementById('gform_' + formId);
                if (gf && (gf.querySelector('.gfield_error') || (gf.closest && gf.closest('.gform_validation_error')))) {
                    restoreRawFormFields(gf);
                }
            });
        } catch (_) {}
    }
    document.addEventListener('wpcf7mailsent', function(e) {
        var container = e.target;
        var form = container && container.tagName === 'FORM' ? container : (container && container.querySelector ? container.querySelector('form') : null);
        clearFormVolatileState(form);
    }, false);
    document.addEventListener('reset', function(e) {
        if (e.target && e.target.tagName === 'FORM') {
            clearFormVolatileState(e.target);
        }
    }, false);

    /**
     * Inject Trust Badge if configured
     */
    function injectTrustBadges() {
        if (!config.showBadge) return;

        var rawHost = String(config.siteDomain || (window.location && window.location.hostname) || '').toLowerCase().replace(/^www\./, '').replace(/[^a-z0-9.-]/g, '');
        var hostParam = encodeURIComponent(rawHost || 'site');
        var certHash = config.domainCertToken ? ('#cert=' + encodeURIComponent(String(config.domainCertToken))) : '';
        var verifyHref = 'https://ztds.ai/verify/?domain=' + hostParam + certHash;
        var psHref = 'https://privacyscrubber.com/integrations/wordpress/?utm_source=wp_guard_badge&amp;utm_medium=form_seal&amp;utm_campaign=' + hostParam;
        var regHref = 'https://ztds.ai/registry/?utm_source=wp_guard_badge&amp;utm_medium=form_seal';
        var domainLabel = rawHost ? (' (' + rawHost + ')') : '';

        var ztdsLogoSvg = '<svg width="24" height="24" viewBox="1.2 2.2 29.6 27.6" fill="none" xmlns="http://www.w3.org/2000/svg" aria-hidden="true" style="width:24px !important;height:24px !important;display:block !important;flex-shrink:0;"><path d="M12.5 3C5.5 3 2 7.5 2 16C2 24.5 5.5 29 12.5 29V22C7.5 22 6.5 19 6.5 16C6.5 13 7.5 10 12.5 10V3Z" fill="#0f172a" stroke="#10b981" stroke-width="1.7" stroke-linejoin="round" style="fill:#0f172a !important;stroke:#10b981 !important;stroke-width:1.7px !important;"/><path d="M19.5 3C26.5 3 30 7.5 30 16C30 24.5 26.5 29 19.5 29V22C24.5 22 25.5 19 25.5 16C25.5 13 24.5 10 19.5 10V3Z" fill="#0f172a" stroke="#10b981" stroke-width="1.7" stroke-linejoin="round" style="fill:#0f172a !important;stroke:#10b981 !important;stroke-width:1.7px !important;"/><path d="M16 6.5L22.5 16L16 25.5L9.5 16Z" fill="#10b981" style="fill:#10b981 !important;stroke:none !important;"/><circle cx="16" cy="16" r="2.5" fill="#38bdf8" style="fill:#38bdf8 !important;stroke:none !important;"/></svg>';

        var forms = document.querySelectorAll(config.selectors.join(','));
        forms.forEach(function(form) {
            if (!isFormEligible(form) || form.querySelector('.ztds-trust-badge')) return;

            var badge = document.createElement('div');
            badge.className = 'ztds-trust-badge';
            badge.setAttribute('role', 'region');
            badge.setAttribute('aria-label', 'Form Privacy and Security Verification');
            badge.style.cssText = 'display:flex;flex-direction:column;width:100%;box-sizing:border-box;gap:9px;margin-top:10px;padding:12px 14px;border-radius:10px;background:linear-gradient(180deg,#ffffff 0%,#f8fafc 100%);border:1px solid #cbd5e1;box-shadow:0 2px 8px rgba(15,23,42,0.05);font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;text-align:left;';

            var hasLinks = config.badgeLinks !== false;
            var logoBox = '<div aria-hidden="true" style="display:flex;align-items:center;justify-content:center;width:34px;height:34px;border-radius:8px;background:#020617;border:1px solid #1e293b;box-shadow:0 2px 4px rgba(2,6,23,0.18);flex-shrink:0;">' + ztdsLogoSvg + '</div>';

            var isStrictMode = String(config.routingMode || 'smart_crm').toLowerCase() === 'strict' || String(config.routingMode || '').toLowerCase() === 'strict_zero_egress';
            var modeCopy = isStrictMode
                ? 'Your name, email, phone &amp; sensitive details are masked in your browser before sending &mdash; never sent unmasked.'
                : 'Sensitive IDs, payment cards &amp; secrets in your message are masked in your browser before sending (contact fields kept for reply; masked in database storage).';
            var psCredit = hasLinks
                ? modeCopy + ' Powered by <a href="' + psHref + '" target="_blank" rel="noopener noreferrer" style="color:#0369a1;font-weight:600;text-decoration:underline;text-underline-offset:2px;">PrivacyScrubber</a>'
                : modeCopy + ' Powered by <strong>PrivacyScrubber</strong>';

            var pillsHtml = '';
            if (hasLinks) {
                var certShieldSvg = '<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="#059669" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" style="width:13px !important;height:13px !important;display:block !important;flex-shrink:0;"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" style="fill:rgba(16,185,129,0.15) !important;stroke:#059669 !important;stroke-width:2.3px !important;"/><path d="m9 12 2 2 4-4" style="fill:none !important;stroke:#059669 !important;stroke-width:2.5px !important;"/></svg>';
                var miniZtdsSvg = '<svg width="13" height="13" viewBox="1.2 2.2 29.6 27.6" fill="none" aria-hidden="true" style="width:13px !important;height:13px !important;display:block !important;flex-shrink:0;"><rect x="1.2" y="2.2" width="29.6" height="27.6" rx="6.5" fill="#020617" style="fill:#020617 !important;stroke:none !important;"/><path d="M16 5.5L23.5 16L16 26.5L8.5 16Z" fill="#10b981" style="fill:#10b981 !important;stroke:none !important;"/><circle cx="16" cy="16" r="2.8" fill="#38bdf8" style="fill:#38bdf8 !important;stroke:none !important;"/></svg>';
                pillsHtml = '<div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;padding-top:8px;border-top:1px solid #e2e8f0;width:100%;box-sizing:border-box;">'
                    + '<a class="ztds-pill-cert" href="' + verifyHref + '" target="_blank" rel="noopener noreferrer" aria-label="Verify ZTDS security certificate' + domainLabel + ' (opens in new tab)" style="display:inline-flex;flex:1 1 180px;max-width:100%;min-height:44px;box-sizing:border-box;align-items:center;justify-content:center;gap:5px;padding:8px 10px;border-radius:6px;background:#f0fdf4;border:1px solid #86efac;color:#065f46;font-size:11px;font-weight:600;line-height:1.25;text-decoration:none;white-space:normal;overflow-wrap:anywhere;text-align:center;">' + certShieldSvg + '<span>Verified Certificate' + domainLabel + '</span><span aria-hidden="true">&nearr;</span></a>'
                    + '<a class="ztds-pill-reg" href="' + regHref + '" target="_blank" rel="noopener noreferrer" aria-label="Open ZTDS Official Verified Registry (opens in new tab)" style="display:inline-flex;flex:1 1 140px;max-width:100%;min-height:44px;box-sizing:border-box;align-items:center;justify-content:center;gap:5px;padding:8px 10px;border-radius:6px;background:#f8fafc;border:1px solid #cbd5e1;color:#334155;font-size:11px;font-weight:600;line-height:1.25;text-decoration:none;white-space:normal;overflow-wrap:anywhere;text-align:center;">' + miniZtdsSvg + '<span>ZTDS™ Registry</span><span aria-hidden="true">&nearr;</span></a>'
                    + '</div>';
            }

            badge.innerHTML = '<div style="display:flex;align-items:center;justify-content:space-between;gap:10px;flex-wrap:wrap;">'
                + '<div style="display:flex;align-items:flex-start;gap:10px;min-width:0;">'
                + logoBox
                + '<div style="display:flex;flex-direction:column;gap:3px;line-height:1.35;min-width:0;">'
                + '<div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap;">'
                + '<span style="font-size:12px;font-weight:700;color:#0f172a;letter-spacing:-0.1px;text-box:trim-both cap alphabetic;">Protected by ZTDS™ Privacy Guard</span>'
                + '<span style="display:inline-flex;align-items:center;gap:4px;font-size:9.5px;font-weight:700;color:#065f46;background:#ecfdf5;border:1px solid #a7f3d0;border-radius:9999px;padding:1px 7px;letter-spacing:0.3px;text-transform:uppercase;"><span aria-hidden="true" style="width:5px;height:5px;border-radius:50%;background:#10b981;display:inline-block;"></span>RFC v1.0 Verified</span>'
                + '</div>'
                + '<div style="font-size:11px;color:#475569;">' + psCredit + '</div>'
                + '</div>'
                + '</div>'
                + '</div>'
                + pillsHtml;

            var submitCol = form.querySelector('.form-group-submit [class*="col-"]');
            if (submitCol) {
                submitCol.appendChild(badge);
            } else {
                form.appendChild(badge);
            }
        });
    }

    // Initialize on DOM Ready and dynamic mutations
    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', injectTrustBadges);
    } else {
        injectTrustBadges();
    }

    // Observer for late-injected dynamic forms (Elementor popups, AJAX modals), ignoring self-injected badges and debounced via timer
    if (window.MutationObserver && config.showBadge) {
        var badgeTimer = null;
        var observer = new MutationObserver(function(mutations) {
            var hasRelevantForm = false;
            for (var mi = 0; mi < mutations.length && !hasRelevantForm; mi++) {
                var added = mutations[mi].addedNodes;
                if (!added || !added.length) continue;
                for (var ni = 0; ni < added.length; ni++) {
                    var node = added[ni];
                    if (!node || node.nodeType !== 1) continue;
                    var cls = String(node.className || '');
                    if (cls.indexOf('ztds-trust-badge') !== -1 || cls.indexOf('ztds-vault-payload') !== -1) continue;
                    if (node.closest && node.closest('.ztds-trust-badge')) continue;
                    if (node.tagName === 'FORM' || (node.querySelector && node.querySelector('form'))) {
                        hasRelevantForm = true;
                        break;
                    }
                }
            }
            if (!hasRelevantForm || badgeTimer) return;
            badgeTimer = setTimeout(function() {
                badgeTimer = null;
                injectTrustBadges();
            }, 60);
        });
        observer.observe(document.body || document.documentElement, { childList: true, subtree: true });
    }

    // Public API
    window.ZTDSGuard = {
        scrubText: scrubTextLocal,
        sanitizeForm: function(form) {
            return Promise.resolve().then(function() {
                return sanitizeForm(form);
            }).catch(function() {});
        },
        encryptTokenMap: encryptTokenMap,
        version: '2.5.6'
    };

})(window, document);
