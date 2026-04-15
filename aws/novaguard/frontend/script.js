/**
 * NovaGuard — AI Policy Firewall Frontend
 * ========================================
 * Handles chat interactions, architecture flow animation,
 * admin panel, cost tracking, and particle effects.
 */

(function () {
    'use strict';

    // ==========================================
    // CONFIGURATION
    // ==========================================
    const API_BASE = window.location.origin.includes('localhost') ? '' : 'https://075k4memb4.execute-api.us-east-1.amazonaws.com/dev';
    const MAX_CHARS = 1000;
    const BUDGET_LIMIT = 7.00; // ~$7 monthly budget

    // ==========================================
    // STATE
    // ==========================================
    const state = {
        isProcessing: false,
        totalCost: 0,
        totalTokens: 0,
        totalQueries: 0,
        blockedQueries: 0,
        queryLog: [],
    };

    // ==========================================
    // DOM REFERENCES
    // ==========================================
    const $ = (sel) => document.querySelector(sel);
    const $$ = (sel) => document.querySelectorAll(sel);

    const els = {
        queryInput: $('#query-input'),
        sendBtn: $('#send-btn'),
        chatArea: $('#chat-area'),
        messagesContainer: $('#messages-container'),
        welcomeMessage: $('#welcome-message'),
        charCount: $('#char-count'),
        statusBadge: $('#status-badge'),
        adminPanel: $('#admin-panel'),
        adminOverlay: $('#admin-overlay'),
        btnAdmin: $('#btn-admin'),
        btnCloseAdmin: $('#btn-close-admin'),
        userRole: $('#user-role'),
        archNodes: $$('.arch-node'),
        archArrows: $$('.arch-arrow'),
        // Admin elements
        sessionCost: $('#session-cost'),
        totalTokensEl: $('#total-tokens'),
        totalQueriesEl: $('#total-queries'),
        blockedQueriesEl: $('#blocked-queries'),
        budgetPercent: $('#budget-percent'),
        costBarFill: $('#cost-bar-fill'),
        queryLog: $('#query-log'),
        kbStatus: $('#kb-status'),
        cedarStatus: $('#cedar-status'),
        policyUpload: $('#policy-upload'),
        btnUpload: $('#btn-upload'),
        uploadStatus: $('#upload-status')
    };

    // ==========================================
    // INITIALIZATION
    // ==========================================
    function init() {
        setupEventListeners();
        initParticles();
        checkHealth();
    }

    // ==========================================
    // EVENT LISTENERS
    // ==========================================
    function setupEventListeners() {
        // Input handling
        els.queryInput.addEventListener('input', handleInput);
        els.queryInput.addEventListener('keydown', (e) => {
            if (e.key === 'Enter' && !e.shiftKey) {
                e.preventDefault();
                sendQuery();
            }
        });

        els.sendBtn.addEventListener('click', sendQuery);

        // Quick prompts
        $$('.quick-prompt').forEach((btn) => {
            btn.addEventListener('click', () => {
                const prompt = btn.dataset.prompt;
                els.queryInput.value = prompt;
                handleInput();
                sendQuery();
            });
        });

        // Admin panel
        els.btnAdmin.addEventListener('click', openAdmin);
        els.btnCloseAdmin.addEventListener('click', closeAdmin);
        els.adminOverlay.addEventListener('click', closeAdmin);

        // Keyboard shortcut
        document.addEventListener('keydown', (e) => {
            if (e.key === 'Escape') closeAdmin();
        });

        // Policy upload
        if (els.btnUpload) {
            els.btnUpload.addEventListener('click', () => els.policyUpload.click());
            els.policyUpload.addEventListener('change', handlePolicyUpload);
        }
    }

    // ==========================================
    // INPUT HANDLING
    // ==========================================
    function handleInput() {
        const val = els.queryInput.value;
        const len = val.length;

        // Update char count
        els.charCount.textContent = len;
        const charCountParent = els.charCount.parentElement;
        charCountParent.className = 'char-count';
        if (len > 900) charCountParent.classList.add('error');
        else if (len > 700) charCountParent.classList.add('warning');

        // Enable/disable send
        els.sendBtn.disabled = len === 0 || len > MAX_CHARS || state.isProcessing;

        // Auto-resize textarea
        els.queryInput.style.height = 'auto';
        els.queryInput.style.height = Math.min(els.queryInput.scrollHeight, 120) + 'px';
    }

    // ==========================================
    // QUERY PROCESSING
    // ==========================================
    async function sendQuery() {
        const query = els.queryInput.value.trim();
        if (!query || state.isProcessing) return;

        state.isProcessing = true;
        els.sendBtn.disabled = true;

        // Hide welcome, show messages
        if (els.welcomeMessage) {
            els.welcomeMessage.style.display = 'none';
        }

        // Add user message
        addMessage('user', query);

        // Clear input
        els.queryInput.value = '';
        els.charCount.textContent = '0';
        els.queryInput.style.height = 'auto';

        // Show typing indicator
        const typingEl = addTypingIndicator();

        // Animate architecture flow
        animateArchFlow();

        try {
            const response = await fetch(`${API_BASE}/query`, {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json',
                    'X-User-Role': els.userRole.value,
                },
                body: JSON.stringify({
                    query: query,
                    user_role: els.userRole.value,
                }),
            });

            const data = await response.json();

            // Remove typing indicator
            typingEl.remove();

            if (data.blocked) {
                addMessage('blocked', data.response, data);
                state.blockedQueries++;
            } else {
                addMessage('assistant', data.response, data);
            }

            // Update stats
            if (data.metadata) {
                const tokens = data.metadata.tokens_used;
                if (tokens) {
                    state.totalTokens += tokens.total || 0;
                }
                const cost = data.metadata.estimated_cost_usd || 0;
                state.totalCost += cost;
            }
            state.totalQueries++;

            // Add to query log
            addQueryLog(query, data);
            updateAdminStats();
        } catch (err) {
            typingEl.remove();
            addMessage('blocked',
                "⚠️ Could not connect to the NovaGuard server. Make sure the local server is running with `python local_server.py`.",
                { guardrail: 'connection_error' }
            );
            console.error('Query failed:', err);
        }

        // Reset architecture flow
        resetArchFlow();
        state.isProcessing = false;
        handleInput();
    }

    // ==========================================
    // MESSAGE RENDERING
    // ==========================================
    function addMessage(type, text, data = null) {
        const msg = document.createElement('div');
        msg.className = `message ${type}`;

        const avatarIcon = type === 'user' ? '👤' : type === 'blocked' ? '🚫' : '🛡️';

        // Convert markdown to HTML robustly
        let escaped = escapeHtml(text).replace(/\*\*(.*?)\*\*/g, '<strong>$1</strong>');
        let lines = escaped.split('\n');
        let htmlText = '';
        let inList = false;
        
        for (let line of lines) {
            let trimmed = line.trim();
            if (trimmed.startsWith('•')) {
                if (!inList) { htmlText += '<ul>'; inList = true; }
                htmlText += `<li>${trimmed.substring(1).trim()}</li>`;
            } else {
                if (inList) { htmlText += '</ul>'; inList = false; }
                if (trimmed === '') htmlText += '<br>';
                else htmlText += `<p>${line}</p>`;
            }
        }
        if (inList) htmlText += '</ul>';

        let metaHtml = '';
        if (data && data.metadata) {
            const m = data.metadata;
            metaHtml = '<div class="message-meta">';

            if (m.model) {
                metaHtml += `<span class="meta-tag">🧠 ${m.model}</span>`;
            }
            if (m.tokens_used && m.tokens_used.total) {
                metaHtml += `<span class="meta-tag">${m.tokens_used.total} tokens</span>`;
            }
            if (m.estimated_cost_usd !== undefined) {
                metaHtml += `<span class="meta-tag cost">💰 $${m.estimated_cost_usd.toFixed(6)}</span>`;
            }
            if (m.knowledge_base_used) {
                metaHtml += `<span class="meta-tag source">📚 RAG Grounded</span>`;
            }
            if (m.confidence_level) {
                const confIcon = m.confidence_level === 'high' ? '🟢' : m.confidence_level === 'medium' ? '🟡' : '🔴';
                metaHtml += `<span class="meta-tag">${confIcon} ${m.confidence_level} confidence</span>`;
            }
            if (m.grounded !== undefined) {
                metaHtml += `<span class="meta-tag">${m.grounded ? '✅' : '⚠️'} ${m.grounded ? 'Verified' : 'Unverified'}</span>`;
            }
            if (m.guardrails_passed) {
                metaHtml += `<span class="meta-tag">🛡️ ${m.guardrails_passed.length} guardrails</span>`;
            }
            if (m.user_role) {
                metaHtml += `<span class="meta-tag">👤 ${m.user_role}</span>`;
            }
            metaHtml += '</div>';
        }

        if (data && data.blocked) {
            metaHtml = '<div class="message-meta">';
            metaHtml += `<span class="meta-tag blocked-tag">🚫 ${data.guardrail || 'blocked'}</span>`;
            if (data.query_id) {
                metaHtml += `<span class="meta-tag">ID: ${data.query_id}</span>`;
            }
            metaHtml += '</div>';
        }

        if (data && data.processing_time_ms !== undefined) {
            metaHtml = metaHtml.replace('</div>',
                `<span class="meta-tag">⚡ ${data.processing_time_ms}ms</span></div>`);
        }

        msg.innerHTML = `
            <div class="message-avatar">${avatarIcon}</div>
            <div class="message-content">
                ${htmlText}
                ${metaHtml}
            </div>
        `;

        els.messagesContainer.appendChild(msg);
        scrollToBottom();
    }

    function addTypingIndicator() {
        const el = document.createElement('div');
        el.className = 'message assistant';
        el.innerHTML = `
            <div class="message-avatar">🛡️</div>
            <div class="message-content">
                <div class="typing-indicator">
                    <span></span><span></span><span></span>
                </div>
            </div>
        `;
        els.messagesContainer.appendChild(el);
        scrollToBottom();
        return el;
    }

    function scrollToBottom() {
        els.chatArea.scrollTop = els.chatArea.scrollHeight;
    }

    function escapeHtml(str) {
        const div = document.createElement('div');
        div.textContent = str;
        return div.innerHTML;
    }

    // ==========================================
    // ARCHITECTURE FLOW ANIMATION
    // ==========================================
    function animateArchFlow() {
        const nodes = Array.from(els.archNodes);
        const arrows = Array.from(els.archArrows);

        let step = 0;
        const interval = setInterval(() => {
            if (step < nodes.length) {
                nodes[step].classList.add('processing');
                if (step > 0) {
                    arrows[step - 1].classList.add('active-flow');
                }
            }
            step++;
            if (step > nodes.length) clearInterval(interval);
        }, 300);
    }

    function resetArchFlow() {
        els.archNodes.forEach((n) => n.classList.remove('processing'));
        els.archArrows.forEach((a) => a.classList.remove('active-flow'));
    }

    // ==========================================
    // ADMIN PANEL
    // ==========================================
    function openAdmin() {
        els.adminPanel.classList.add('open');
        els.adminOverlay.classList.add('visible');
        updateAdminStats();
    }

    function closeAdmin() {
        els.adminPanel.classList.remove('open');
        els.adminOverlay.classList.remove('visible');
    }

    function updateAdminStats() {
        els.sessionCost.textContent = `$${state.totalCost.toFixed(6)}`;
        els.totalTokensEl.textContent = state.totalTokens.toLocaleString();
        els.totalQueriesEl.textContent = state.totalQueries;
        els.blockedQueriesEl.textContent = state.blockedQueries;

        const pct = Math.min((state.totalCost / BUDGET_LIMIT) * 100, 100);
        els.budgetPercent.textContent = `${pct.toFixed(2)}%`;
        els.costBarFill.style.width = `${pct}%`;
        if (pct > 80) els.costBarFill.classList.add('warning');
        else els.costBarFill.classList.remove('warning');
    }

    function addQueryLog(query, data) {
        // Remove empty state
        const emptyEl = els.queryLog.querySelector('.log-empty');
        if (emptyEl) emptyEl.remove();

        const entry = document.createElement('div');
        entry.className = `log-entry${data.blocked ? ' blocked' : ''}`;

        const icon = data.blocked ? '🚫' : '✅';
        const time = new Date().toLocaleTimeString();
        const tokens = data.metadata?.tokens_used?.total || 0;

        entry.innerHTML = `
            <span class="log-icon">${icon}</span>
            <div class="log-details">
                <div class="log-query">${escapeHtml(query)}</div>
                <div class="log-meta">
                    <span>${time}</span>
                    <span>${tokens} tok</span>
                    <span>${data.processing_time_ms || 0}ms</span>
                </div>
            </div>
        `;

        els.queryLog.prepend(entry);

        // Keep only last 50 entries
        while (els.queryLog.children.length > 50) {
            els.queryLog.removeChild(els.queryLog.lastChild);
        }
    }

    // ==========================================
    // HEALTH CHECK
    // ==========================================
    async function checkHealth() {
        try {
            const res = await fetch(`${API_BASE}/health`);
            const data = await res.json();

            if (data.status === 'healthy') {
                els.statusBadge.className = 'status-badge';
                els.statusBadge.querySelector('.status-text').textContent = 'System Online';
                els.kbStatus.textContent = data.knowledge_base_configured
                    ? '● Configured' : '● Mock Mode';
                els.kbStatus.className = `si-value ${data.knowledge_base_configured ? 'online' : ''}`;
                els.cedarStatus.textContent = data.cedar_configured
                    ? '● Active' : '● Local RBAC';
                els.cedarStatus.className = `si-value ${data.cedar_configured ? 'online' : ''}`;
            }
        } catch {
            els.statusBadge.className = 'status-badge error';
            els.statusBadge.querySelector('.status-text').textContent = 'Server Offline';
            els.kbStatus.textContent = '● Offline';
            els.kbStatus.className = 'si-value offline';
            els.cedarStatus.textContent = '● Offline';
            els.cedarStatus.className = 'si-value offline';
        }
    }

    // ==========================================
    // PARTICLE SYSTEM
    // ==========================================
    function initParticles() {
        const canvas = document.getElementById('particles');
        if (!canvas) return;
        const ctx = canvas.getContext('2d');

        function resize() {
            canvas.width = window.innerWidth;
            canvas.height = window.innerHeight;
        }
        resize();
        window.addEventListener('resize', resize);

        const particles = [];
        const COUNT = 40;

        for (let i = 0; i < COUNT; i++) {
            particles.push({
                x: Math.random() * canvas.width,
                y: Math.random() * canvas.height,
                vx: (Math.random() - 0.5) * 0.3,
                vy: (Math.random() - 0.5) * 0.3,
                r: Math.random() * 1.5 + 0.5,
                alpha: Math.random() * 0.3 + 0.1,
            });
        }

        function draw() {
            ctx.clearRect(0, 0, canvas.width, canvas.height);

            particles.forEach((p) => {
                p.x += p.vx;
                p.y += p.vy;
                if (p.x < 0) p.x = canvas.width;
                if (p.x > canvas.width) p.x = 0;
                if (p.y < 0) p.y = canvas.height;
                if (p.y > canvas.height) p.y = 0;

                ctx.beginPath();
                ctx.arc(p.x, p.y, p.r, 0, Math.PI * 2);
                ctx.fillStyle = `rgba(99, 102, 241, ${p.alpha})`;
                ctx.fill();
            });

            // Draw connections
            for (let i = 0; i < particles.length; i++) {
                for (let j = i + 1; j < particles.length; j++) {
                    const dx = particles[i].x - particles[j].x;
                    const dy = particles[i].y - particles[j].y;
                    const dist = Math.sqrt(dx * dx + dy * dy);
                    if (dist < 150) {
                        ctx.beginPath();
                        ctx.moveTo(particles[i].x, particles[i].y);
                        ctx.lineTo(particles[j].x, particles[j].y);
                        ctx.strokeStyle = `rgba(99, 102, 241, ${0.06 * (1 - dist / 150)})`;
                        ctx.lineWidth = 0.5;
                        ctx.stroke();
                    }
                }
            }

            requestAnimationFrame(draw);
        }
        draw();
    }

    // ==========================================
    // POLICY UPLOAD
    // ==========================================
    async function handlePolicyUpload(e) {
        const file = e.target.files[0];
        if (!file) return;
        
        els.uploadStatus.style.display = 'block';
        els.uploadStatus.className = 'upload-status';
        els.uploadStatus.textContent = `Uploading ${file.name}...`;
        
        const formData = new FormData();
        formData.append('file', file);
        
        try {
            const res = await fetch(`${API_BASE}/admin/upload`, {
                method: 'POST',
                body: formData
            });
            const data = await res.json();
            
            if (res.ok) {
                els.uploadStatus.textContent = '✅ Policy successfully updated and indexed!';
            } else {
                els.uploadStatus.className = 'upload-status error';
                els.uploadStatus.textContent = `❌ Upload failed: ${data.error || 'Server error'}`;
            }
        } catch (err) {
            els.uploadStatus.className = 'upload-status error';
            els.uploadStatus.textContent = '❌ Failed to connect to backend';
        }
        
        // Reset file input
        els.policyUpload.value = '';
    }

    // ==========================================
    // BOOT
    // ==========================================
    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', init);
    } else {
        init();
    }
})();
