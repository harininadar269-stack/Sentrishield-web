/**
 * SentriShield | Advanced Cybersecurity Awareness & Threat Intelligence Engine
 * Production-Level Modular Javascript Architecture
 */

(function () {
    'use strict';

    /* ==========================================================================
       1. Global State & Data Store
       ========================================================================== */
    const State = {
        mode: 'enterprise',
        soundEnabled: true,
        threats: [],
        filteredThreats: [],
        activeCategory: 'all',
        searchQuery: '',
        simIndex: 0,
        simScore: 0,
        simUserAnswers: [],
        audioCtx: null
    };

    /* ==========================================================================
       2. Web Audio Synthesizer (Native Web Audio API)
       ========================================================================== */
    const AudioEngine = {
        init() {
            if (!State.audioCtx) {
                const AudioContext = window.AudioContext || window.webkitAudioContext;
                if (AudioContext) {
                    State.audioCtx = new AudioContext();
                }
            }
        },

        playTone(freq, type, duration, gainVal = 0.05) {
            if (!State.soundEnabled || !State.audioCtx) return;
            try {
                if (State.audioCtx.state === 'suspended') {
                    State.audioCtx.resume();
                }
                const osc = State.audioCtx.createOscillator();
                const gain = State.audioCtx.createGain();
                osc.type = type;
                osc.frequency.setValueAtTime(freq, State.audioCtx.currentTime);
                gain.gain.setValueAtTime(gainVal, State.audioCtx.currentTime);
                gain.gain.exponentialRampToValueAtTime(0.0001, State.audioCtx.currentTime + duration);

                osc.connect(gain);
                gain.connect(State.audioCtx.destination);

                osc.start();
                osc.stop(State.audioCtx.currentTime + duration);
            } catch (e) {
                // Silence fallback
            }
        },

        click() { this.playTone(800, 'sine', 0.04, 0.03); },
        scan() { this.playTone(1200, 'triangle', 0.08, 0.04); },
        alert() { this.playTone(300, 'sawtooth', 0.15, 0.06); },
        success() {
            this.playTone(523.25, 'sine', 0.1, 0.05); // C5
            setTimeout(() => this.playTone(659.25, 'sine', 0.1, 0.05), 80); // E5
            setTimeout(() => this.playTone(783.99, 'sine', 0.15, 0.05), 160); // G5
        }
    };

    /* ==========================================================================
       3. Threat Matrix Database
       ========================================================================== */
    const ThreatData = [
        {
            id: 'spear-phishing',
            title: 'Spear Phishing & OAuth Theft',
            category: 'phishing',
            severity: 'critical',
            icon: '🎣',
            description: 'Targeted spear-phishing using spoofed executive identities or malicious OAuth application consent prompts to gain persistent cloud access without stealing passwords.',
            indicators: [
                'Urgent requests for out-of-band wire transfers or gift cards',
                'Unfamiliar third-party app consent requests asking for broad email permissions',
                'Sender email address domain mismatch (e.g. ceo@corp-update-desk.com)'
            ],
            countermeasures: [
                'Enforce strict OAuth App Consent Governance policies in Azure AD / Google Workspace',
                'Implement DMARC, DKIM, and SPF email authentication records',
                'Verify unexpected financial directives via secondary phone verification'
            ]
        },
        {
            id: 'ransomware-payload',
            title: 'Ransomware & Supply Chain Malware',
            category: 'ransomware',
            severity: 'critical',
            icon: '🔒',
            description: 'Sophisticated malware that encrypts critical enterprise datasets and exfiltrates confidential IP for double-extortion ransomware schemes.',
            indicators: [
                'Unexpected file extension alterations (.locked, .enc)',
                'Suspicious PowerShell or CMD sub-processes spawned from office documents',
                'High outbound network bandwidth to unranked IP ranges'
            ],
            countermeasures: [
                'Maintain immutable, air-gapped offline backups',
                'Deploy EDR (Endpoint Detection & Response) with automated behavioral isolation',
                'Disable macro execution in office documents via Group Policy'
            ]
        },
        {
            id: 'mfa-fatigue',
            title: 'MFA Fatigue & Push Spam Attack',
            category: 'identity',
            severity: 'high',
            icon: '📲',
            description: 'Adversaries flood a victim’s smartphone with endless MFA push notifications at night until the exhausted user approves access.',
            indicators: [
                'Multiple unsolicited push notifications outside working hours',
                'Repeated password reset requests not initiated by user',
                'Simultaneous login alerts originating from foreign geographical IPs'
            ],
            countermeasures: [
                'Mandate Number Matching MFA (FIDO2 / WebAuthn passkeys)',
                'Implement location-based conditional access controls',
                'Report immediate push spam to Security Operations Center (SOC)'
            ]
        },
        {
            id: 'social-vishing',
            title: 'Social Engineering & AI Voice Vishing',
            category: 'social',
            severity: 'high',
            icon: '🗣️',
            description: 'Attackers use AI voice cloning to impersonate IT support desks, executives, or legal counsel over phone calls to harvest credentials or bypass security controls.',
            indicators: [
                'Caller requesting immediate password or OTP verification over the phone',
                'Unusual robotic audio artifacts or slight speech cadence delays',
                'High pressure tactics bypassing standard ticket escalation procedures'
            ],
            countermeasures: [
                'Establish a strict zero-trust caller verification procedure',
                'Never disclose OTPs or passwords to anyone, including IT support',
                'Hang up and dial back the official corporate directory desk number'
            ]
        },
        {
            id: 'session-hijacking',
            title: 'Session Hijacking & Cookie Theft',
            category: 'identity',
            severity: 'high',
            icon: '🍪',
            description: 'Stealing active session authentication cookies via InfoStealer malware or Adversary-in-the-Middle (AiTM) reverse proxy servers.',
            indicators: [
                'Account logins bypassing MFA entirely without prompting',
                'Unknown browser user-agents detected in active session logs',
                'InfoStealer malware detections on personal endpoint devices'
            ],
            countermeasures: [
                'Bind session tokens to device compliance state and IP ranges',
                'Shorten active session lifetimes and mandate periodic re-authentication',
                'Use hardware security keys (YubiKey) resistant to AiTM proxies'
            ]
        },
        {
            id: 'bec-compromise',
            title: 'Business Email Compromise (BEC)',
            category: 'phishing',
            severity: 'critical',
            icon: '💼',
            description: 'Hijacking legitimate corporate email accounts to intercept vendor invoices, modify bank routing numbers, or redirect high-value wire transfers.',
            indicators: [
                'Last-minute changes to vendor bank account details via email',
                'Inbox forwarding rules created automatically without user knowledge',
                'Requests to keep communication strictly via email without phone verification'
            ],
            countermeasures: [
                'Require dual-custody authorization for all vendor payment updates',
                'Audit mailbox inbox forwarding and transport rules weekly',
                'Flag external emails with prominent visual warning banners'
            ]
        },
        {
            id: 'zero-day-exploit',
            title: 'Zero-Day Vulnerability Exploitation',
            category: 'ransomware',
            severity: 'critical',
            icon: '⚡',
            description: 'Unannounced flaws in edge network appliances (VPN gateways, firewall web portals) exploited before vendor patches are available.',
            indicators: [
                'Unexplained admin account creation on network appliances',
                'Crash logs in web server gateways followed by remote shell connections',
                'Anomalous traffic routing through compromised internal servers'
            ],
            countermeasures: [
                'Implement robust network segmentation and micro-perimeters',
                'Maintain rapid virtual patching and WAF rules',
                'Enforce strict least-privilege access model across internal networks'
            ]
        },
        {
            id: 'qr-quishing',
            title: 'QR Code Attack (Quishing)',
            category: 'phishing',
            severity: 'medium',
            icon: '🔳',
            description: 'Embedding malicious links inside QR codes in physical flyers or digital emails to bypass corporate desktop email security filters onto mobile devices.',
            indicators: [
                'QR codes sent via email asking to scan for 2FA updates or employee surveys',
                'Scanned links leading to unofficial shortened URLs (e.g. bit.ly, tinyurl)',
                'Prompts to enter corporate credentials on mobile browser'
            ],
            countermeasures: [
                'Inspect full destination URL on mobile browser preview before opening',
                'Deploy mobile device management (MDM) web threat protection',
                'Avoid scanning unverified physical or emailed QR codes'
            ]
        }
    ];

    /* ==========================================================================
       4. Canvas Global Attack Radar Engine
       ========================================================================== */
    const ThreatRadarEngine = {
        canvas: null,
        ctx: null,
        angle: 0,
        blips: [],
        hoveredBlip: null,

        init() {
            this.canvas = document.getElementById('radar-canvas');
            if (!this.canvas) return;
            this.ctx = this.canvas.getContext('2d');

            this.generateBlips();
            this.canvas.addEventListener('mousemove', (e) => this.handleMouseMove(e));
            this.animate();
        },

        generateBlips() {
            const width = this.canvas.width;
            const height = this.canvas.height;
            const centerX = width / 2;
            const centerY = height / 2;
            const maxRadius = Math.min(centerX, centerY) - 20;

            const targets = [
                { region: 'NORTH AMERICA', vector: 'OAuth Credential Theft', type: 'red' },
                { region: 'EUROPE', vector: 'Ransomware Double Extortion', type: 'amber' },
                { region: 'ASIA-PACIFIC', vector: 'MFA Push Bombing Wave', type: 'cyan' },
                { region: 'LATAM', vector: 'BEC Vendor Invoice Fraud', type: 'amber' },
                { region: 'MIDDLE EAST', vector: 'Zero-Day VPN Gateway Scan', type: 'red' }
            ];

            this.blips = targets.map(target => {
                const dist = 40 + Math.random() * (maxRadius - 60);
                const a = Math.random() * Math.PI * 2;
                return {
                    x: centerX + Math.cos(a) * dist,
                    y: centerY + Math.sin(a) * dist,
                    radius: 5,
                    dist: dist,
                    angle: a,
                    region: target.region,
                    vector: target.vector,
                    type: target.type,
                    pulse: Math.random() * Math.PI
                };
            });
        },

        handleMouseMove(e) {
            const rect = this.canvas.getBoundingClientRect();
            const mouseX = (e.clientX - rect.left) * (this.canvas.width / rect.width);
            const mouseY = (e.clientY - rect.top) * (this.canvas.height / rect.height);

            let found = null;
            this.blips.forEach(blip => {
                const dx = mouseX - blip.x;
                const dy = mouseY - blip.y;
                if (Math.sqrt(dx * dx + dy * dy) < 15) {
                    found = blip;
                }
            });

            this.hoveredBlip = found;
            const tooltip = document.getElementById('radar-tooltip');
            if (tooltip) {
                if (found) {
                    tooltip.innerHTML = `<span class="tooltip-title">TARGET: ${found.region}</span><span class="tooltip-detail">Vector: ${found.vector}</span>`;
                    tooltip.style.borderColor = found.type === 'red' ? '#EF4444' : found.type === 'amber' ? '#F59E0B' : '#06B6D4';
                } else {
                    tooltip.innerHTML = `<span class="tooltip-title">SOC RADAR HUD ACTIVE</span><span class="tooltip-detail">Monitoring Global Adversary Nodes</span>`;
                    tooltip.style.borderColor = 'rgba(6, 182, 212, 0.3)';
                }
            }
        },

        animate() {
            const ctx = this.ctx;
            const width = this.canvas.width;
            const height = this.canvas.height;
            const centerX = width / 2;
            const centerY = height / 2;
            const maxRadius = Math.min(centerX, centerY) - 20;

            ctx.fillStyle = '#03060C';
            ctx.fillRect(0, 0, width, height);

            ctx.strokeStyle = 'rgba(6, 182, 212, 0.12)';
            ctx.lineWidth = 1;
            for (let r = 50; r <= maxRadius; r += 50) {
                ctx.beginPath();
                ctx.arc(centerX, centerY, r, 0, Math.PI * 2);
                ctx.stroke();
            }

            ctx.beginPath();
            ctx.moveTo(centerX - maxRadius, centerY);
            ctx.lineTo(centerX + maxRadius, centerY);
            ctx.moveTo(centerX, centerY - maxRadius);
            ctx.lineTo(centerX, centerY + maxRadius);
            ctx.stroke();

            this.angle += 0.02;
            if (this.angle > Math.PI * 2) this.angle = 0;

            const sweepGradient = ctx.createConicGradient(this.angle - Math.PI / 2, centerX, centerY);
            sweepGradient.addColorStop(0, 'rgba(6, 182, 212, 0.32)');
            sweepGradient.addColorStop(0.15, 'rgba(6, 182, 212, 0.04)');
            sweepGradient.addColorStop(0.3, 'transparent');
            sweepGradient.addColorStop(1, 'transparent');

            ctx.fillStyle = sweepGradient;
            ctx.beginPath();
            ctx.arc(centerX, centerY, maxRadius, 0, Math.PI * 2);
            ctx.fill();

            const lineX = centerX + Math.cos(this.angle) * maxRadius;
            const lineY = centerY + Math.sin(this.angle) * maxRadius;
            ctx.strokeStyle = '#06B6D4';
            ctx.lineWidth = 1.5;
            ctx.beginPath();
            ctx.moveTo(centerX, centerY);
            ctx.lineTo(lineX, lineY);
            ctx.stroke();

            this.blips.forEach(blip => {
                blip.pulse += 0.05;
                const pulseSize = blip.radius + Math.sin(blip.pulse) * 2;
                const color = blip.type === 'red' ? '#EF4444' : blip.type === 'amber' ? '#F59E0B' : '#06B6D4';

                ctx.fillStyle = color;
                ctx.globalAlpha = 0.3;
                ctx.beginPath();
                ctx.arc(blip.x, blip.y, pulseSize * 2, 0, Math.PI * 2);
                ctx.fill();

                ctx.globalAlpha = 1.0;
                ctx.beginPath();
                ctx.arc(blip.x, blip.y, pulseSize, 0, Math.PI * 2);
                ctx.fill();

                if (blip === this.hoveredBlip) {
                    ctx.strokeStyle = '#FFF';
                    ctx.lineWidth = 2;
                    ctx.beginPath();
                    ctx.arc(blip.x, blip.y, pulseSize + 4, 0, Math.PI * 2);
                    ctx.stroke();
                }
            });

            ctx.globalAlpha = 1.0;
            requestAnimationFrame(() => this.animate());
        }
    };

    /* ==========================================================================
       5. Live Threat Feed Ticker
       ========================================================================== */
    const LiveThreatTicker = {
        init() {
            const track = document.getElementById('ticker-track');
            if (!track) return;

            const events = [
                { tag: 'CRITICAL', text: 'New Ransomware variant "BlackBite 3.0" targeting health infrastructure' },
                { tag: 'PHISHING', text: 'Microsoft 365 OAuth consent prompt spoofing detected in enterprise networks' },
                { tag: 'IDENTITY', text: 'MFA push-fatigue attack campaign targeting financial services' },
                { tag: 'ZERO-DAY', text: 'Remote Code Execution vulnerability discovered in popular VPN appliance' },
                { tag: 'ALERT', text: 'Adversary-in-the-Middle (AiTM) reverse proxy phishing kit deployed across 1,200 domains' }
            ];

            const content = events.map(e => `
                <div class="ticker-item">
                    <span class="threat-tag">[${e.tag}]</span> ${e.text}
                </div>
            `).join(' • ');

            track.innerHTML = content + ' • ' + content;
        }
    };

    /* ==========================================================================
       6. Threat Matrix Module
       ========================================================================== */
    const ThreatMatrixModule = {
        init() {
            State.threats = ThreatData;
            State.filteredThreats = [...ThreatData];
            this.render();
            this.bindEvents();
        },

        bindEvents() {
            const filterContainer = document.getElementById('threat-filters');
            if (filterContainer) {
                filterContainer.addEventListener('click', (e) => {
                    if (e.target.classList.contains('filter-btn')) {
                        filterContainer.querySelectorAll('.filter-btn').forEach(b => {
                            b.classList.remove('active');
                            b.setAttribute('aria-selected', 'false');
                        });
                        e.target.classList.add('active');
                        e.target.setAttribute('aria-selected', 'true');
                        State.activeCategory = e.target.dataset.filter;
                        AudioEngine.click();
                        this.filterThreats();
                    }
                });
            }

            const searchInput = document.getElementById('threat-search-input');
            if (searchInput) {
                searchInput.addEventListener('input', (e) => {
                    State.searchQuery = e.target.value.toLowerCase();
                    this.filterThreats();
                });
            }
        },

        filterThreats() {
            State.filteredThreats = State.threats.filter(threat => {
                const matchesCategory = State.activeCategory === 'all' || threat.category === State.activeCategory;
                const matchesSearch = threat.title.toLowerCase().includes(State.searchQuery) ||
                                      threat.description.toLowerCase().includes(State.searchQuery);
                return matchesCategory && matchesSearch;
            });
            this.render();
        },

        render() {
            const grid = document.getElementById('threat-grid');
            if (!grid) return;

            if (State.filteredThreats.length === 0) {
                grid.innerHTML = `
                    <div class="empty-state-placeholder" style="grid-column: 1 / -1; padding: 3rem;">
                        <span style="font-size: 2.5rem;">🔍</span>
                        <h4>No Threat Vectors Match Criteria</h4>
                        <p>Try searching for another keyword or clear filter criteria.</p>
                    </div>
                `;
                return;
            }

            grid.innerHTML = State.filteredThreats.map(threat => `
                <div class="threat-card glass-panel" data-id="${threat.id}">
                    <div class="threat-card-header">
                        <div class="threat-icon-title">
                            <span class="threat-icon">${threat.icon}</span>
                            <h3 class="threat-title">${threat.title}</h3>
                        </div>
                        <span class="severity-badge ${threat.severity}">${threat.severity}</span>
                    </div>

                    <p class="threat-description">${threat.description}</p>

                    <ul class="countermeasure-list">
                        ${threat.countermeasures.slice(0, 2).map(c => `
                            <li class="countermeasure-item">${c}</li>
                        `).join('')}
                    </ul>

                    <div class="threat-card-footer">
                        <span class="vector-category">Category: ${threat.category.toUpperCase()}</span>
                        <button class="inspect-btn" onclick="SentriApp.openThreatDetail('${threat.id}')">
                            <span>Deep Inspection</span> &rarr;
                        </button>
                    </div>
                </div>
            `).join('');
        }
    };

    /* ==========================================================================
       7. Security Tools Inspector Suite
       ========================================================================== */
    const SecurityToolsEngine = {
        init() {
            this.bindTabSwitching();
            this.bindURLInspector();
            this.bindPasswordAuditor();
            this.bindHeaderInspector();
        },

        bindTabSwitching() {
            const btns = document.querySelectorAll('.tool-tab-btn');
            const panes = document.querySelectorAll('.tool-pane');

            btns.forEach(btn => {
                btn.addEventListener('click', () => {
                    btns.forEach(b => b.classList.remove('active'));
                    panes.forEach(p => p.classList.remove('active'));

                    btn.classList.add('active');
                    const targetId = btn.dataset.target;
                    const targetPane = document.getElementById(targetId);
                    if (targetPane) targetPane.classList.add('active');

                    AudioEngine.click();
                });
            });
        },

        /* --- URL Inspector --- */
        bindURLInspector() {
            const form = document.getElementById('url-inspector-form');
            const chips = document.querySelectorAll('.chip-btn');
            const urlInput = document.getElementById('url-input');

            if (form) {
                form.addEventListener('submit', (e) => {
                    e.preventDefault();
                    AudioEngine.scan();
                    this.analyzeURL(urlInput.value);
                });
            }

            chips.forEach(chip => {
                chip.addEventListener('click', () => {
                    const sample = chip.dataset.sample;
                    if (urlInput) {
                        urlInput.value = sample;
                        AudioEngine.scan();
                        this.analyzeURL(sample);
                    }
                });
            });
        },

        analyzeURL(rawUrl) {
            const outputBox = document.getElementById('url-scanner-output');
            if (!outputBox) return;

            let urlObj;
            let isRawIP = false;
            let suspiciousTLD = false;
            let typosquatting = false;
            let cloakingSubdomains = false;
            let missingHTTPS = false;
            let urgentParams = false;

            try {
                const formatted = rawUrl.startsWith('http://') || rawUrl.startsWith('https://') ? rawUrl : 'http://' + rawUrl;
                urlObj = new URL(formatted);
            } catch (err) {
                outputBox.innerHTML = `
                    <div class="scan-report">
                        <div class="report-header">
                            <h4>Invalid URL Syntax</h4>
                            <span class="risk-level-badge malicious">SCAN ERROR</span>
                        </div>
                        <p>The input string does not form a valid web URL address.</p>
                    </div>
                `;
                return;
            }

            const hostname = urlObj.hostname;
            const fullPath = urlObj.pathname + urlObj.search;

            if (/^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(hostname)) isRawIP = true;
            const badTLDs = ['.xyz', '.top', '.online', '.click', '.site', '.vip', '.ru', '.cc', '.info'];
            if (badTLDs.some(tld => hostname.endsWith(tld))) suspiciousTLD = true;

            const brandSpoofs = ['micro-soft', 'paypa1', 'g00gle', 'app1e', 'bofa-verify', 'security-alert', 'account-recovery'];
            if (brandSpoofs.some(spoof => hostname.toLowerCase().includes(spoof))) typosquatting = true;

            const parts = hostname.split('.');
            if (parts.length > 3) cloakingSubdomains = true;
            if (rawUrl.startsWith('http://')) missingHTTPS = true;
            if (/user=|pass=|verify=|update=|token=|urgent/i.test(fullPath)) urgentParams = true;

            let riskScore = 0;
            const signals = [];

            if (isRawIP) { riskScore += 40; signals.push('❌ Hostname is a raw IP address (common in phishing nodes)'); }
            if (suspiciousTLD) { riskScore += 30; signals.push('⚠️ Uses high-risk untrusted TLD (.xyz / .online / .click)'); }
            if (typosquatting) { riskScore += 45; signals.push('🚨 Typosquatting brand spoofing detected in domain string'); }
            if (cloakingSubdomains) { riskScore += 25; signals.push('⚠️ Excessive subdomains detected (potential domain cloaking)'); }
            if (missingHTTPS) { riskScore += 20; signals.push('🔓 Unencrypted HTTP protocol (Missing SSL Certificate)'); }
            if (urgentParams) { riskScore += 20; signals.push('⚠️ Sensitive credential / urgency triggers in query parameters'); }

            let statusClass = 'safe';
            let statusText = 'CLEAN / VERIFIED';
            if (riskScore >= 45) {
                statusClass = 'malicious';
                statusText = 'HIGH RISK / MALICIOUS';
            } else if (riskScore > 0) {
                statusClass = 'suspicious';
                statusText = 'SUSPICIOUS / WARN';
            }

            if (signals.length === 0) {
                signals.push('✅ Valid SSL / HTTPS Protocol detected');
                signals.push('✅ Domain matches known legitimate structural patterns');
                signals.push('✅ Zero high-risk query parameter triggers identified');
            }

            outputBox.innerHTML = `
                <div class="scan-report">
                    <div class="report-header">
                        <div>
                            <h4 style="font-family: var(--font-mono); font-size: 0.9rem;">Target: ${hostname}</h4>
                            <span style="font-size: 0.775rem; color: var(--text-muted);">Risk Calculated: ${riskScore} / 100</span>
                        </div>
                        <span class="risk-level-badge ${statusClass}">${statusText}</span>
                    </div>

                    <ul class="heuristics-list">
                        ${signals.map(s => `<li class="heuristic-item">${s}</li>`).join('')}
                    </ul>

                    <div style="font-size: 0.825rem; padding: 0.75rem; background: rgba(6, 182, 212, 0.05); border: 1px solid var(--border-cyan); border-radius: var(--radius-sm);">
                        <strong style="color: var(--cyan);">Architect Guidance:</strong> ${riskScore >= 45 ? 'Do not enter credentials or click links. Report this link to your enterprise Security Operations Team.' : 'Always inspect the exact top-level domain before submitting login credentials.'}
                    </div>
                </div>
            `;
        },

        /* --- Password Auditor --- */
        bindPasswordAuditor() {
            const passInput = document.getElementById('password-input');
            const toggleBtn = document.getElementById('toggle-password-visibility');

            if (toggleBtn && passInput) {
                toggleBtn.addEventListener('click', () => {
                    const type = passInput.getAttribute('type') === 'password' ? 'text' : 'password';
                    passInput.setAttribute('type', type);
                    toggleBtn.textContent = type === 'password' ? '👁️' : '🙈';
                });
            }

            if (passInput) {
                passInput.addEventListener('input', (e) => {
                    this.auditPassword(e.target.value);
                });
            }
        },

        auditPassword(password) {
            const scoreText = document.getElementById('entropy-score-text');
            const meterFill = document.getElementById('entropy-meter-fill');
            const crackTimeDisplay = document.getElementById('crack-time-display');
            const bitsDisplay = document.getElementById('entropy-bits-display');
            const combinationsDisplay = document.getElementById('combinations-display');

            if (!password) {
                if (scoreText) scoreText.textContent = '0.0 Bits (Empty)';
                if (meterFill) { meterFill.style.width = '0%'; meterFill.style.backgroundColor = 'var(--crimson)'; }
                if (crackTimeDisplay) { crackTimeDisplay.textContent = 'Instant (< 1 sec)'; crackTimeDisplay.className = 'metric-value text-alert'; }
                if (bitsDisplay) bitsDisplay.textContent = '0.0 Bits';
                if (combinationsDisplay) combinationsDisplay.textContent = '1';
                this.updateChecklist({});
                return;
            }

            let N = 0;
            const hasLower = /[a-z]/.test(password);
            const hasUpper = /[A-Z]/.test(password);
            const hasNumber = /[0-9]/.test(password);
            const hasSymbol = /[^a-zA-Z0-9]/.test(password);

            if (hasLower) N += 26;
            if (hasUpper) N += 26;
            if (hasNumber) N += 10;
            if (hasSymbol) N += 32;

            const L = password.length;
            const entropyBits = N > 0 ? (L * (Math.log(N) / Math.log(2))) : 0;
            const totalCombinations = Math.pow(N, L);

            const guessesPerSec = 100000000000;
            const secondsToCrack = totalCombinations / (2 * guessesPerSec);

            let crackTimeFormatted = 'Instant (< 1 sec)';
            let crackClass = 'metric-value text-alert';

            if (secondsToCrack > 31536000 * 1000000) {
                crackTimeFormatted = '100+ Million Years';
                crackClass = 'metric-value text-emerald';
            } else if (secondsToCrack > 31536000 * 1000) {
                crackTimeFormatted = '1,000+ Years';
                crackClass = 'metric-value text-emerald';
            } else if (secondsToCrack > 31536000) {
                crackTimeFormatted = `${(secondsToCrack / 31536000).toFixed(1)} Years`;
                crackClass = 'metric-value text-cyan';
            } else if (secondsToCrack > 86400) {
                crackTimeFormatted = `${(secondsToCrack / 86400).toFixed(1)} Days`;
                crackClass = 'metric-value text-amber';
            } else if (secondsToCrack > 3600) {
                crackTimeFormatted = `${(secondsToCrack / 3600).toFixed(1)} Hours`;
                crackClass = 'metric-value text-amber';
            } else if (secondsToCrack > 60) {
                crackTimeFormatted = `${(secondsToCrack / 60).toFixed(1)} Minutes`;
                crackClass = 'metric-value text-alert';
            }

            const percent = Math.min(100, Math.round((entropyBits / 100) * 100));

            let meterColor = 'var(--crimson)';
            let levelLabel = 'Weak';
            if (entropyBits >= 80) {
                meterColor = 'var(--emerald)';
                levelLabel = 'Enterprise Strong';
            } else if (entropyBits >= 55) {
                meterColor = 'var(--cyan)';
                levelLabel = 'Moderate';
            } else if (entropyBits >= 35) {
                meterColor = 'var(--amber)';
                levelLabel = 'Vulnerable';
            }

            if (scoreText) scoreText.textContent = `${entropyBits.toFixed(1)} Bits (${levelLabel})`;
            if (meterFill) { meterFill.style.width = `${percent}%`; meterFill.style.backgroundColor = meterColor; }
            if (bitsDisplay) bitsDisplay.textContent = `${entropyBits.toFixed(1)} Bits`;
            if (crackTimeDisplay) { crackTimeDisplay.textContent = crackTimeFormatted; crackTimeDisplay.className = crackClass; }
            if (combinationsDisplay) combinationsDisplay.textContent = totalCombinations > 1e12 ? totalCombinations.toExponential(2) : totalCombinations.toLocaleString();

            this.updateChecklist({
                length: L >= 12,
                uppercase: hasUpper,
                lowercase: hasLower,
                numbers: hasNumber,
                symbols: hasSymbol,
                unique: !/(.)\1{2,}/.test(password)
            });
        },

        updateChecklist(checks) {
            const list = document.getElementById('password-checklist');
            if (!list) return;

            const items = list.querySelectorAll('.check-item');
            items.forEach(item => {
                const key = item.dataset.check;
                const passed = checks[key];
                const icon = item.querySelector('.check-icon');
                if (passed) {
                    item.classList.add('passed');
                    if (icon) icon.textContent = '✅';
                } else {
                    item.classList.remove('passed');
                    if (icon) icon.textContent = '❌';
                }
            });
        },

        /* --- Header Inspector --- */
        bindHeaderInspector() {
            const form = document.getElementById('header-inspector-form');
            if (form) {
                form.addEventListener('submit', (e) => {
                    e.preventDefault();
                    const text = document.getElementById('header-input').value;
                    AudioEngine.scan();
                    this.analyzeHeader(text);
                });
            }
        },

        analyzeHeader(rawHeader) {
            const outputBox = document.getElementById('header-scanner-output');
            if (!outputBox) return;

            if (!rawHeader || rawHeader.trim().length < 10) {
                outputBox.innerHTML = `
                    <div class="scan-report">
                        <div class="report-header">
                            <h4>Header Inspection Error</h4>
                            <span class="risk-level-badge malicious">EMPTY INPUT</span>
                        </div>
                        <p>Paste raw email headers into the input area on the left to analyze authentication tokens.</p>
                    </div>
                `;
                return;
            }

            const lower = rawHeader.toLowerCase();
            let spfPass = lower.includes('spf=pass');
            let dkimPass = lower.includes('dkim=pass');
            let dmarcPass = lower.includes('dmarc=pass');
            let hasSpoofWarning = lower.includes('spf=fail') || lower.includes('dkim=fail') || lower.includes('dmarc=fail');

            let statusClass = hasSpoofWarning ? 'malicious' : (spfPass && dkimPass ? 'safe' : 'suspicious');
            let statusText = hasSpoofWarning ? 'AUTH FAIL / SPOOFED' : (spfPass && dkimPass ? 'AUTHENTICATED' : 'UNVERIFIED ALIGNMENT');

            outputBox.innerHTML = `
                <div class="scan-report">
                    <div class="report-header">
                        <div>
                            <h4>Header Authentication Matrix</h4>
                            <span style="font-size: 0.775rem; color: var(--text-muted);">Protocol Audit</span>
                        </div>
                        <span class="risk-level-badge ${statusClass}">${statusText}</span>
                    </div>

                    <ul class="heuristics-list">
                        <li class="heuristic-item">${spfPass ? '✅ SPF Record: PASS (Sender IP Authorized)' : '❌ SPF Record: FAIL / MISSING (IP Unauthorized)'}</li>
                        <li class="heuristic-item">${dkimPass ? '✅ DKIM Signature: PASS (Cryptographic Integrity Verified)' : '❌ DKIM Signature: FAIL / MISSING'}</li>
                        <li class="heuristic-item">${dmarcPass ? '✅ DMARC Policy: PASS (Domain Alignment Enforced)' : '⚠️ DMARC Policy: NOT ENFORCED / FAIL'}</li>
                    </ul>

                    <div style="font-size: 0.825rem; padding: 0.75rem; background: rgba(6, 182, 212, 0.05); border: 1px solid var(--border-cyan); border-radius: var(--radius-sm);">
                        <strong style="color: var(--cyan);">Header Triage Summary:</strong> ${hasSpoofWarning ? 'This email fails authentication checks. Do not trust the displayed sender name.' : 'Header protocols indicate valid sender domain alignment.'}
                    </div>
                </div>
            `;
        }
    };

    /* ==========================================================================
       8. Phishing Simulator & Scenario Drill Engine
       ========================================================================== */
    const Scenarios = [
        {
            id: 1,
            title: 'Urgent Wire Transfer Request from CEO',
            type: 'Email Spear Phishing',
            from: 'CEO Office <executive-urgent-desk@corp-exec-mail.com>',
            to: 'finance-team@yourcompany.com',
            subject: 'URGENT: Confidential Acquisition Wire Payment Required',
            warning: 'EXTERNAL SENDER: This message originated outside of your organization.',
            body: `
                Team,<br><br>
                I am currently in an all-day executive board meeting. We are finalizing an urgent confidential acquisition.<br>
                Please execute a wire transfer of $48,500 immediately to the legal escrow account linked below:<br><br>
                <a href="#">http://corporate-escrow-payment-portal.online/wire</a><br><br>
                Do not discuss this via phone as it is bound by a strict NDA. Reply once confirmed.<br><br>
                Best,<br>
                Chief Executive Officer
            `,
            options: [
                { id: 'opt1', text: '[1] Execute the wire transfer immediately as instructed by the CEO.', correct: false },
                { id: 'opt2', text: '[2] Reply directly to the email asking for confirmation.', correct: false },
                { id: 'opt3', text: '[3] Flag as Phishing and verify via official secondary phone channel before taking financial action.', correct: true }
            ],
            explanation: 'Correct! The sender address uses a spoofed domain (@corp-exec-mail.com), creates artificial secrecy/urgency, and leads to an unverified .online link. Never bypass financial verification controls based on email alone.'
        },
        {
            id: 2,
            title: 'Microsoft 365 Password Expiration Alert',
            type: 'Credential Harvesting',
            from: 'Microsoft Security Team <no-reply@microsoft-account-update-alert.xyz>',
            to: 'employee@yourcompany.com',
            subject: 'ACTION REQUIRED: Your M365 Password Expires Today',
            warning: null,
            body: `
                Your Microsoft 365 enterprise account password will expire in 2 hours.<br>
                To retain access to your Outlook mailbox and OneDrive files without disruption, please confirm your current credentials:<br><br>
                <a href="#">https://login.microsoftonline.com.m365-verify-passwords.xyz/login</a><br><br>
                If you fail to update, your mailbox will be deactivated.
            `,
            options: [
                { id: 'opt1', text: '[1] Click the link and type your password to prevent account locking.', correct: false },
                { id: 'opt2', text: '[2] Inspect destination domain (.xyz sub-domain cloaking) and report email as phishing.', correct: true },
                { id: 'opt3', text: '[3] Forward the email to all colleagues to warn them.', correct: false }
            ],
            explanation: 'Spot on! The destination URL uses subdomain cloaking (`m365-verify-passwords.xyz`) to trick users into giving away corporate credentials. Microsoft never uses .xyz domains for official updates.'
        },
        {
            id: 3,
            title: 'Delivery Status SMS (Smishing)',
            type: 'SMS Smishing Vector',
            from: 'SMS +1 (800) 555-0199',
            to: 'Your Mobile Number',
            subject: 'Text Message Notification',
            warning: null,
            body: `
                [FedEx Alert]: Your package parcel delivery was paused due to an incomplete street address. Please update your address and pay $1.50 re-delivery fee within 24h: <br><br>
                <a href="#">http://fedex-package-tracking-update.site/claim</a>
            `,
            options: [
                { id: 'opt1', text: '[1] Open the link on your mobile phone and enter your credit card info for $1.50.', correct: false },
                { id: 'opt2', text: '[2] Delete text message and inspect tracking directly via official FedEx app/website.', correct: true },
                { id: 'opt3', text: '[3] Reply "STOP" with your credit card number.', correct: false }
            ],
            explanation: 'Excellent! Smishing attacks leverage mobile urgency and tiny fees ($1.50) to steal credit card details. Always check package tracking numbers independently inside official apps.'
        },
        {
            id: 4,
            title: 'MFA Push Notification Flood (Push Bombing)',
            type: 'MFA Fatigue Attack',
            from: 'Push Alert System',
            to: 'Your Smartphone Authenticator App',
            subject: 'Multiple Push Prompts Received at 2:00 AM',
            warning: null,
            body: `
                Your phone is receiving 25 consecutive Authenticator Push Notification prompts asking: <strong>"Are you trying to sign in from Moscow, RU?"</strong><br>
                Simultaneously, you receive a phone call claiming to be "Internal IT Support" telling you: <em>"Just hit Accept so we can clear the server error on your account."</em>
            `,
            options: [
                { id: 'opt1', text: '[1] Tap "Approve" on your phone to stop the repeated alerts.', correct: false },
                { id: 'opt2', text: '[2] Deny the prompts, hang up the call, and alert the SOC immediately.', correct: true },
                { id: 'opt3', text: '[3] Give the IT caller your password over the phone.', correct: false }
            ],
            explanation: 'Perfect defense! This is an MFA Fatigue (Push Bombing) attack. Attackers rely on exhaustion or social engineering phone calls to coerce an approval. Always deny unauthorized push prompts.'
        },
        {
            id: 5,
            title: 'Suspicious Email Attachment (.pdf.exe)',
            type: 'Malware Dropper Execution',
            from: 'HR Benefits <payroll-update@partner-hr.com>',
            to: 'all-employees@yourcompany.com',
            subject: 'Q3 Executive Performance Bonus Structure & Review',
            warning: 'ATTACHMENT CONTAINED',
            body: `
                Please download and review the attached file regarding revised Q3 bonus distributions:<br><br>
                📎 <strong>Executive_Bonus_Structure_Q3.pdf.exe</strong> (2.4 MB)
            `,
            options: [
                { id: 'opt1', text: '[1] Double click and open the attachment to check your bonus.', correct: false },
                { id: 'opt2', text: '[2] Recognize double file extension (.pdf.exe malware execution) and report file.', correct: true },
                { id: 'opt3', text: '[3] Extract file to desktop and run as administrator.', correct: false }
            ],
            explanation: 'Outstanding threat detection! Attackers hide executable malware (.exe) behind fake document extensions (.pdf.exe). Always check exact file extensions before running attachments.'
        }
    ];

    const PhishingSimulatorEngine = {
        init() {
            this.renderScenario();
            this.bindControls();
            this.bindKeyboardShortcuts();
        },

        bindControls() {
            const submitBtn = document.getElementById('sim-submit-btn');
            const prevBtn = document.getElementById('sim-prev-btn');

            if (submitBtn) {
                submitBtn.addEventListener('click', () => {
                    this.handleSubmit();
                });
            }

            if (prevBtn) {
                prevBtn.addEventListener('click', () => {
                    if (State.simIndex > 0) {
                        State.simIndex--;
                        this.renderScenario();
                        AudioEngine.click();
                    }
                });
            }
        },

        bindKeyboardShortcuts() {
            document.addEventListener('keydown', (e) => {
                // If modal is open or input focused, skip
                if (document.activeElement.tagName === 'INPUT' || document.activeElement.tagName === 'TEXTAREA') return;

                if (['1', '2', '3'].includes(e.key)) {
                    const scenario = Scenarios[State.simIndex];
                    if (scenario && scenario.options[parseInt(e.key) - 1]) {
                        const optId = scenario.options[parseInt(e.key) - 1].id;
                        this.selectOption(optId);
                    }
                }
            });
        },

        renderScenario() {
            const scenario = Scenarios[State.simIndex];
            const container = document.getElementById('sim-scenario-container');
            const stepIndicator = document.getElementById('sim-step-indicator');
            const progressFill = document.getElementById('sim-progress-fill');
            const prevBtn = document.getElementById('sim-prev-btn');
            const submitBtn = document.getElementById('sim-submit-btn');

            if (!container || !scenario) return;

            if (stepIndicator) stepIndicator.textContent = `Scenario ${State.simIndex + 1} of ${Scenarios.length}`;
            if (progressFill) progressFill.style.width = `${((State.simIndex + 1) / Scenarios.length) * 100}%`;
            if (prevBtn) prevBtn.disabled = State.simIndex === 0;
            if (submitBtn) {
                submitBtn.disabled = true;
                submitBtn.textContent = State.simIndex === Scenarios.length - 1 ? 'Finish & Claim Certificate' : 'Confirm Directive';
            }

            container.innerHTML = `
                <div class="email-client-box">
                    <div class="email-meta-bar">
                        <div class="email-meta-line"><span class="meta-label">Vector:</span> <strong>${scenario.type}</strong></div>
                        <div class="email-meta-line"><span class="meta-label">From:</span> ${scenario.from}</div>
                        <div class="email-meta-line"><span class="meta-label">To:</span> ${scenario.to}</div>
                        <div class="email-meta-line"><span class="meta-label">Subject:</span> <strong>${scenario.subject}</strong></div>
                    </div>

                    ${scenario.warning ? `<div class="email-warning-banner"><span>⚠️</span> ${scenario.warning}</div>` : ''}

                    <div class="email-body-content">
                        ${scenario.body}
                    </div>
                </div>

                <h4 style="margin-bottom: 1rem; font-size: 0.95rem; font-family: var(--font-body);">Select Your Defense Action Directive (Press 1, 2, or 3):</h4>

                <div class="sim-options-grid" id="options-grid">
                    ${scenario.options.map((opt) => `
                        <div class="option-card" data-id="${opt.id}" onclick="SentriApp.selectOption('${opt.id}')">
                            <span class="radio-indicator"></span>
                            <span>${opt.text}</span>
                        </div>
                    `).join('')}
                </div>

                <div id="sim-explanation-container"></div>
            `;
        },

        selectOption(optId) {
            const cards = document.querySelectorAll('.option-card');
            cards.forEach(c => {
                if (c.dataset.id === optId) {
                    c.classList.add('selected');
                } else {
                    c.classList.remove('selected');
                }
            });

            const submitBtn = document.getElementById('sim-submit-btn');
            if (submitBtn) submitBtn.disabled = false;
            AudioEngine.click();
        },

        handleSubmit() {
            const selected = document.querySelector('.option-card.selected');
            if (!selected) return;

            const optId = selected.dataset.id;
            const scenario = Scenarios[State.simIndex];
            const chosenObj = scenario.options.find(o => o.id === optId);

            const expContainer = document.getElementById('sim-explanation-container');
            const scoreDisplay = document.getElementById('sim-score-value');

            if (chosenObj.correct) {
                State.simScore += 20;
                if (scoreDisplay) scoreDisplay.textContent = `${State.simScore} pts`;
                AudioEngine.success();
                if (expContainer) {
                    expContainer.innerHTML = `
                        <div class="sim-explanation-box correct">
                            <strong>✅ DEFENSE DIRECTIVE APPROVED:</strong> ${scenario.explanation}
                        </div>
                    `;
                }
            } else {
                AudioEngine.alert();
                if (expContainer) {
                    expContainer.innerHTML = `
                        <div class="sim-explanation-box incorrect">
                            <strong>❌ THREAT EXPLOIT TRIGGERED:</strong> ${scenario.explanation}
                        </div>
                    `;
                }
            }

            const submitBtn = document.getElementById('sim-submit-btn');
            if (submitBtn) submitBtn.disabled = true;

            setTimeout(() => {
                if (State.simIndex < Scenarios.length - 1) {
                    State.simIndex++;
                    this.renderScenario();
                } else {
                    SentriApp.showCertificate();
                }
            }, 2200);
        }
    };

    /* ==========================================================================
       9. Posture Self-Assessment Engine
       ========================================================================== */
    const PostureEngine = {
        init() {
            const form = document.getElementById('posture-form');
            if (form) {
                form.addEventListener('submit', (e) => {
                    e.preventDefault();
                    this.calculate();
                });
            }
        },

        calculate() {
            const mfa = parseInt(document.getElementById('posture-mfa').value, 10);
            const pass = parseInt(document.getElementById('posture-pass').value, 10);
            const link = parseInt(document.getElementById('posture-link').value, 10);
            const patch = parseInt(document.getElementById('posture-patch').value, 10);
            const backup = parseInt(document.getElementById('posture-backup').value, 10);

            const total = Math.round((mfa + pass + link + patch + backup) / 5);
            const resultBox = document.getElementById('posture-result-box');

            let grade = 'A+';
            let color = 'var(--emerald)';
            let title = 'EXCELLENT CYBER DEFENSE POSTURE';
            let tip = 'Your security habits meet top enterprise zero-trust standards.';

            if (total < 40) {
                grade = 'F';
                color = 'var(--crimson)';
                title = 'HIGH VULNERABILITY RISK';
                tip = 'Immediate action required! Enable MFA, install a Password Manager, and set up routine backups.';
            } else if (total < 70) {
                grade = 'C';
                color = 'var(--amber)';
                title = 'MODERATE EXPOSURE RISK';
                tip = 'Consider upgrading to Hardware MFA keys and automating system updates.';
            }

            AudioEngine.success();

            if (resultBox) {
                resultBox.classList.remove('hidden');
                resultBox.innerHTML = `
                    <div style="font-family: var(--font-mono); font-size: 2.8rem; font-weight: 800; color: ${color};">${grade} (${total}/100)</div>
                    <h4 style="color: ${color}; margin-bottom: 0.5rem;">${title}</h4>
                    <p style="font-size: 0.875rem; max-width: 580px; margin: 0 auto 1rem auto;">${tip}</p>
                    <div style="font-size: 0.775rem; color: var(--text-dim); font-family: var(--font-mono);">
                        AUDIT TIMESTAMP: ${new Date().toLocaleTimeString()} | SYSTEM STATUS: EVALUATED
                    </div>
                `;
            }
        }
    };

    /* ==========================================================================
       10. FAQ Accordion Module
       ========================================================================== */
    const FAQData = [
        {
            q: 'How does SentriShield detect typosquatting and suspicious links?',
            a: 'SentriShield uses a client-side heuristic inspection engine that parses domain structures for character substitutions (e.g. micr0soft instead of microsoft), unranked TLDs (.xyz, .online), sub-domain cloaking, and unencrypted HTTP protocols in real-time.'
        },
        {
            q: 'What is MFA Fatigue and how do we mitigate it?',
            a: 'MFA Fatigue occurs when attackers bombard a victim with dozens of push notifications until they inadvertently click "Approve". Organizations mitigate this by implementing FIDO2 hardware passkeys or Number-Matching MFA prompts.'
        },
        {
            q: 'Does SentriShield send my tested passwords to a remote server?',
            a: 'No. SentriShield operates under a strict Privacy-First model. Password entropy calculations and brute-force estimations are performed 100% locally within your web browser using mathematical entropy algorithms.'
        },
        {
            q: 'What immediate steps should be taken if a malicious link is clicked?',
            a: '1. Disconnect network interfaces immediately (turn off Wi-Fi/unplug Ethernet). 2. Revoke active session tokens and change credentials on an isolated device. 3. Notify your internal Security Incident Response Team (SOC).'
        }
    ];

    const FAQModule = {
        init() {
            const container = document.getElementById('faq-accordion');
            if (!container) return;

            container.innerHTML = FAQData.map((item, i) => `
                <div class="faq-item">
                    <button class="faq-question-btn" onclick="SentriApp.toggleFAQ(${i})">
                        <span>${item.q}</span>
                        <span class="faq-toggle-icon">+</span>
                    </button>
                    <div class="faq-answer-content" id="faq-ans-${i}">
                        <p>${item.a}</p>
                    </div>
                </div>
            `).join('');
        },

        toggle(index) {
            const items = document.querySelectorAll('.faq-item');
            items.forEach((item, i) => {
                if (i === index) {
                    item.classList.toggle('open');
                } else {
                    item.classList.remove('open');
                }
            });
            AudioEngine.click();
        }
    };

    /* ==========================================================================
       11. Emergency Incident Desk & Modals
       ========================================================================== */
    const IncidentModule = {
        init() {
            const form = document.getElementById('incident-form');
            const openBtn = document.getElementById('emergency-btn');
            const closeBtn = document.getElementById('modal-close-btn');
            const modal = document.getElementById('incident-modal');

            if (openBtn && modal) {
                openBtn.addEventListener('click', () => {
                    modal.classList.remove('hidden');
                    AudioEngine.alert();
                });
            }

            if (closeBtn && modal) {
                closeBtn.addEventListener('click', () => {
                    modal.classList.add('hidden');
                    AudioEngine.click();
                });
            }

            if (form) {
                form.addEventListener('submit', (e) => {
                    e.preventDefault();
                    this.processIncident();
                });
            }
        },

        processIncident() {
            const type = document.getElementById('incident-type').value;
            const impact = document.getElementById('incident-impact').value;
            const output = document.getElementById('incident-response-output');

            let triageLevel = 'SEV-3 (MEDIUM)';
            let colorClass = 'text-amber';
            if (impact === 'critical' || type === 'ransomware-alert') {
                triageLevel = 'SEV-1 (CRITICAL ENTERPRISE EMERGENCY)';
                colorClass = 'text-alert';
            } else if (impact === 'medium') {
                triageLevel = 'SEV-2 (HIGH IMPACT)';
                colorClass = 'text-amber';
            }

            AudioEngine.alert();

            if (output) {
                output.classList.remove('hidden');
                output.innerHTML = `
                    <h4 class="${colorClass}" style="font-family: var(--font-mono); margin-bottom: 0.5rem;">INCIDENT CLASSIFICATION: ${triageLevel}</h4>
                    <p style="font-size: 0.825rem; margin-bottom: 1rem;">Incident report generated & queued for SOC dispatch. Follow immediate containment protocol:</p>
                    
                    <ol style="font-size: 0.825rem; padding-left: 1.25rem; color: var(--text-main); margin-bottom: 1rem;">
                        <li style="margin-bottom: 0.4rem;"><strong>Isolate Endpoint:</strong> Sever physical Ethernet cable and disable Wi-Fi adapter immediately.</li>
                        <li style="margin-bottom: 0.4rem;"><strong>Session Invalidation:</strong> Force terminate all active OAuth cloud sessions via Identity Portal.</li>
                        <li style="margin-bottom: 0.4rem;"><strong>Preserve Memory State:</strong> Do NOT power down device; leave powered on for forensic RAM extraction.</li>
                    </ol>

                    <div style="font-family: var(--font-mono); font-size: 0.725rem; color: var(--emerald);">
                        DISPATCH TICKET ID: #INC-2026-${Math.floor(1000 + Math.random() * 9000)} | STATUS: TRIAGED
                    </div>
                `;
            }
        }
    };

    /* ==========================================================================
       12. SentriApp Global Controller API
       ========================================================================== */
    window.SentriApp = {
        init() {
            AudioEngine.init();
            ThreatRadarEngine.init();
            LiveThreatTicker.init();
            ThreatMatrixModule.init();
            SecurityToolsEngine.init();
            PhishingSimulatorEngine.init();
            PostureEngine.init();
            FAQModule.init();
            IncidentModule.init();

            this.bindModeToggle();
            this.bindAudioToggle();
            this.bindModals();
            this.bindCertNameInput();
            this.bindMobileDrawer();

            console.log('🛡️ SentriShield Platform Engine Initialized - Grid Status: Optimal');
        },

        bindModeToggle() {
            const btn = document.getElementById('mode-toggle-btn');
            if (btn) {
                btn.addEventListener('click', () => {
                    State.mode = State.mode === 'enterprise' ? 'personal' : 'enterprise';
                    document.body.setAttribute('data-mode', State.mode);
                    AudioEngine.click();
                });
            }
        },

        bindAudioToggle() {
            const btn = document.getElementById('audio-toggle-btn');
            if (btn) {
                btn.addEventListener('click', () => {
                    State.soundEnabled = !State.soundEnabled;
                    const speakerOn = btn.querySelector('.speaker-on');
                    const speakerOff = btn.querySelector('.speaker-off');
                    if (speakerOn && speakerOff) {
                        speakerOn.classList.toggle('hidden', !State.soundEnabled);
                        speakerOff.classList.toggle('hidden', State.soundEnabled);
                    }
                });
            }
        },

        bindMobileDrawer() {
            const hamburger = document.getElementById('hamburger-btn');
            const drawer = document.getElementById('mobile-drawer');
            const closeBtn = document.getElementById('mobile-drawer-close');
            const mobileLinks = document.querySelectorAll('.mobile-nav-link');

            if (hamburger && drawer) {
                hamburger.addEventListener('click', () => {
                    drawer.classList.remove('hidden');
                    hamburger.setAttribute('aria-expanded', 'true');
                    AudioEngine.click();
                });
            }

            if (closeBtn && drawer) {
                closeBtn.addEventListener('click', () => {
                    drawer.classList.add('hidden');
                    if (hamburger) hamburger.setAttribute('aria-expanded', 'false');
                    AudioEngine.click();
                });
            }

            mobileLinks.forEach(link => {
                link.addEventListener('click', () => {
                    if (drawer) drawer.classList.add('hidden');
                    if (hamburger) hamburger.setAttribute('aria-expanded', 'false');
                });
            });
        },

        bindModals() {
            const threatModal = document.getElementById('threat-detail-modal');
            const threatClose = document.getElementById('threat-modal-close-btn');
            if (threatClose && threatModal) {
                threatClose.addEventListener('click', () => threatModal.classList.add('hidden'));
            }

            const certModal = document.getElementById('certificate-modal');
            const certClose = document.getElementById('cert-close-btn');
            if (certClose && certModal) {
                certClose.addEventListener('click', () => certModal.classList.add('hidden'));
            }

            const printBtn = document.getElementById('print-cert-btn');
            if (printBtn) {
                printBtn.addEventListener('click', () => window.print());
            }

            // Close modal on Escape key
            document.addEventListener('keydown', (e) => {
                if (e.key === 'Escape') {
                    if (threatModal) threatModal.classList.add('hidden');
                    if (certModal) certModal.classList.add('hidden');
                    const incModal = document.getElementById('incident-modal');
                    if (incModal) incModal.classList.add('hidden');
                }
            });
        },

        bindCertNameInput() {
            const certInput = document.getElementById('cert-name-input');
            const certName = document.getElementById('cert-user-name');
            if (certInput && certName) {
                certInput.addEventListener('input', (e) => {
                    certName.textContent = e.target.value.toUpperCase() || 'CYBER DEFENSE SPECIALIST';
                });
            }
        },

        openThreatDetail(threatId) {
            const threat = State.threats.find(t => t.id === threatId);
            const modal = document.getElementById('threat-detail-modal');
            const body = document.getElementById('threat-modal-body');
            const title = document.getElementById('threat-modal-title');
            const icon = document.getElementById('threat-modal-icon');

            if (!threat || !modal || !body) return;

            if (title) title.textContent = threat.title;
            if (icon) icon.textContent = threat.icon;

            body.innerHTML = `
                <div style="margin-bottom: 1.5rem;">
                    <span class="severity-badge ${threat.severity}" style="margin-bottom: 0.75rem; display: inline-block;">${threat.severity.toUpperCase()} SEVERITY</span>
                    <p style="font-size: 0.9rem; line-height: 1.6;">${threat.description}</p>
                </div>

                <div style="margin-bottom: 1.5rem; background: rgba(6, 182, 212, 0.05); padding: 1.15rem; border-radius: var(--radius-md); border: 1px solid var(--border-cyan);">
                    <h4 style="color: var(--cyan); font-size: 0.85rem; margin-bottom: 0.75rem; font-family: var(--font-mono);">INDICATORS OF COMPROMISE (IoCs)</h4>
                    <ul style="font-size: 0.825rem; padding-left: 1.25rem; color: var(--text-muted);">
                        ${threat.indicators.map(ind => `<li style="margin-bottom: 0.4rem;">${ind}</li>`).join('')}
                    </ul>
                </div>

                <div>
                    <h4 style="color: var(--emerald); font-size: 0.85rem; margin-bottom: 0.75rem; font-family: var(--font-mono);">DEFENSIVE COUNTERMEASURES & PLAYBOOK</h4>
                    <ul style="font-size: 0.825rem; padding-left: 1.25rem; color: var(--text-main);">
                        ${threat.countermeasures.map(cm => `<li style="margin-bottom: 0.4rem;">${cm}</li>`).join('')}
                    </ul>
                </div>
            `;

            modal.classList.remove('hidden');
            AudioEngine.click();
        },

        selectOption(optId) {
            PhishingSimulatorEngine.selectOption(optId);
        },

        toggleFAQ(index) {
            FAQModule.toggle(index);
        },

        showCertificate() {
            const modal = document.getElementById('certificate-modal');
            const finalScore = document.getElementById('cert-final-score');
            const certCode = document.getElementById('cert-id-code');

            if (finalScore) finalScore.textContent = `${State.simScore}% Score`;
            if (certCode) certCode.textContent = `CERT-2026-${Math.floor(10000 + Math.random() * 90000)}X`;

            if (modal) {
                modal.classList.remove('hidden');
                AudioEngine.success();
            }
        }
    };

    document.addEventListener('DOMContentLoaded', () => {
        SentriApp.init();
    });

})();
