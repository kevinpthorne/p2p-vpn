// p2p-vpn P2P VPN Frontend Application Logic

// Client State
let currentTab = 'dashboard';
let profiles = [];
let activeProfileId = '';
let isConnected = false;
let logEventSource = null;
let uptimeInterval = null;
let uptimeSeconds = 0;
let routePolicy = { profileId: '', ignored: [], acceptExit: false };
let routeMutationPending = false;
let lifecyclePending = false;
let statusEpoch = 0;
let statusRequest = 0;
let appliedStatusRequest = 0;
let policyReady = false;
const nativeRequests = new Map();
let nativeRequestSequence = 0;

function hasNativeBridge() {
    return typeof window.P2PVpnNative?.postMessage === 'function';
}

function nativeAction(action, profileId = '') {
    if (!['127.0.0.1', 'localhost', '[::1]'].includes(window.location.hostname)) {
        return Promise.reject(new Error('Native actions are restricted to the local dashboard.'));
    }
    const id = `${Date.now()}-${++nativeRequestSequence}`;
    return new Promise((resolve, reject) => {
        nativeRequests.set(id, { resolve, reject });
        try {
            window.P2PVpnNative.postMessage(JSON.stringify({ id, action, profile_id: profileId }));
        } catch (err) {
            nativeRequests.delete(id);
            reject(err);
        }
    });
}

window.p2pVpnNativeResult = (result) => {
    const pending = nativeRequests.get(result?.id);
    if (!pending) return;
    nativeRequests.delete(result.id);
    if (result.success === true) pending.resolve();
    else pending.reject(new Error(typeof result.error === 'string' ? result.error : result.error?.message || 'Native action cancelled or failed.'));
};

function updateRouteControls() {
    const disabled = !policyReady || !routePolicy.profileId || routeMutationPending || lifecyclePending;
    const exitToggle = document.getElementById('toggle-exit-node');
    exitToggle.checked = routePolicy.acceptExit;
    exitToggle.disabled = disabled;
    document.querySelectorAll('button.route-chip').forEach(button => { button.disabled = disabled; });
}

async function selectRoutePolicy(ignored, acceptExit) {
    if (!policyReady || !routePolicy.profileId || routeMutationPending || lifecyclePending) return;
    routeMutationPending = true;
    const profileId = routePolicy.profileId;
    statusEpoch++;
    updateRouteControls();
    try {
        const result = await apiFetch('/api/routes/select', {
            method: 'POST',
            body: JSON.stringify({
                profile_id: profileId,
                ignored_subnets: [...ignored],
                accept_exit_node: acceptExit
            })
        });
        if (result.error) throw new Error(result.error);
        const saved = profiles.find(profile => profile.id === profileId);
        if (saved) {
            saved.ignored_subnets = [...ignored];
            saved.accept_exit_node = acceptExit;
        }
    } catch (err) {
        alert(`Unable to update route policy: ${err.message}`);
    } finally {
        statusEpoch++;
        await pollStatus(true);
        routeMutationPending = false;
        updateRouteControls();
    }
}

// Speed history for chart (last 30 seconds)
const maxChartPoints = 30;
const speedHistory = {
    down: Array(maxChartPoints).fill(0),
    up: Array(maxChartPoints).fill(0)
};

// Canvas Map Node State
let mapNodes = [];
let mapLinks = [];
let mapCenter = { x: 0, y: 0 };

// CSS variable resolution helper
let cssVarCache = {};
function getCssVar(name, fallback) {
    if (!cssVarCache[name]) {
        const val = getComputedStyle(document.documentElement).getPropertyValue(name).trim();
        if (val) {
            cssVarCache[name] = val;
        } else {
            return fallback;
        }
    }
    return cssVarCache[name];
}

// Initialize App
document.addEventListener('DOMContentLoaded', () => {
    initTabs();
    initProfiles();
    initPKI();
    initLogs();
    document.getElementById('toggle-exit-node').addEventListener('change', (event) => {
        const acceptExit = event.target.checked;
        event.target.checked = routePolicy.acceptExit;
        selectRoutePolicy(routePolicy.ignored, acceptExit);
    });
    
    // Start periodic status updates
    pollStatus();
    setInterval(pollStatus, 1000);
    
    // Setup canvas resize listener
    const meshCanvas = document.getElementById('mesh-canvas');
    if (meshCanvas) {
        window.addEventListener('resize', resizeMapCanvas);
        resizeMapCanvas();
        requestAnimationFrame(animateMeshMap);
    }
});

// Tab Navigation
function initTabs() {
    const navButtons = document.querySelectorAll('.nav-btn');
    const tabViews = document.querySelectorAll('.tab-view');
    
    navButtons.forEach(btn => {
        btn.addEventListener('click', () => {
            const tabId = btn.getAttribute('data-tab');
            currentTab = tabId;
            
            navButtons.forEach(b => b.classList.remove('active'));
            tabViews.forEach(v => v.classList.remove('active'));
            
            btn.classList.add('active');
            document.getElementById(`view-${tabId}`).classList.add('active');
            
            if (tabId === 'dashboard') {
                resizeMapCanvas();
            }
        });
    });
}

// REST API Helpers
async function apiFetch(endpoint, options = {}) {
    try {
        const response = await fetch(endpoint, {
            ...options,
            headers: {
                'Content-Type': 'application/json',
                ...options.headers
            }
        });
        if (!response.ok) {
            const errText = await response.text();
            throw new Error(errText || response.statusText);
        }
        return await response.json();
    } catch (err) {
        console.error(`API Error (${endpoint}):`, err);
        return { error: err.message };
    }
}

// Status Polling
async function pollStatus(force = false) {
    if (!force && (routeMutationPending || lifecyclePending)) return;
    const epoch = statusEpoch;
    const request = ++statusRequest;
    const data = await apiFetch('/api/status');
    if (epoch !== statusEpoch || request < appliedStatusRequest) return;
    if (data.error) {
        policyReady = false;
        if (lifecyclePending) {
            document.getElementById('vpn-toggle').checked = isConnected;
            document.getElementById('status-text').textContent = 'STATUS UNAVAILABLE';
            document.getElementById('status-dot').className = 'status-dot disconnected';
        }
        updateRouteControls();
        return;
    }
    appliedStatusRequest = request;
    policyReady = true;
    
    // Update Connection State
    const statusDot = document.getElementById('status-dot');
    const statusText = document.getElementById('status-text');
    const toggleInput = document.getElementById('vpn-toggle');
    const subtitle = document.getElementById('connection-subtitle');
    
    isConnected = data.connected;
    
    if (data.connected) {
        statusDot.className = 'status-dot connected';
        statusText.textContent = 'CONNECTED';
        statusText.style.color = 'var(--accent-green)';
        subtitle.textContent = `VPN active on cluster: ${data.cluster}`;
        toggleInput.checked = true;
        
        // Handle Uptime timer
        if (!uptimeInterval) {
            uptimeSeconds = data.uptime_seconds;
            startUptimeTimer();
        }
    } else {
        statusDot.className = 'status-dot disconnected';
        statusText.textContent = 'DISCONNECTED';
        statusText.style.color = 'var(--text-secondary)';
        subtitle.textContent = 'Secure, encrypted P2P tunnel interface';
        toggleInput.checked = false;
        
        stopUptimeTimer();
    }
    
    document.getElementById('local-peer-id').textContent = data.local_peer_id || 'Not Connected';
    document.getElementById('active-profile-name').textContent = data.active_profile || 'None';
    document.getElementById('vpn-ip-val').textContent = data.virtual_ip || '-';
    
    activeProfileId = data.active_profile_id || '';
    routePolicy = {
        profileId: activeProfileId,
        ignored: [...new Set((data.ignored_subnets || []).map(canonicalIPv4CIDR).filter(Boolean))],
        acceptExit: data.accept_exit_node === true
    };
    
    // Update performance stats
    updateSpeedIndicator('down-speed', data.down_speed_bps);
    updateSpeedIndicator('up-speed', data.up_speed_bps);
    
    // Push speed to history
    speedHistory.down.push(data.down_speed_bps);
    speedHistory.down.shift();
    speedHistory.up.push(data.up_speed_bps);
    speedHistory.up.shift();
    
    drawSpeedChart();
    
    // Update peers table & graph data
    updatePeersData(data);
    updateNetworkWarnings(data.warnings);
    updateRouteControls();
}

// Uptime Timer
function startUptimeTimer() {
    stopUptimeTimer();
    const uptimeVal = document.getElementById('uptime-val');
    
    const format = (s) => {
        const h = Math.floor(s / 3600);
        const m = Math.floor((s % 3600) / 60);
        const sec = s % 60;
        return [h, m, sec].map(v => v.toString().padStart(2, '0')).join(':');
    };
    
    uptimeVal.textContent = format(uptimeSeconds);
    uptimeInterval = setInterval(() => {
        uptimeSeconds++;
        uptimeVal.textContent = format(uptimeSeconds);
    }, 1000);
}

function stopUptimeTimer() {
    if (uptimeInterval) {
        clearInterval(uptimeInterval);
        uptimeInterval = null;
    }
    uptimeSeconds = 0;
    document.getElementById('uptime-val').textContent = '00:00:00';
}

function updateSpeedIndicator(elementId, bps) {
    const el = document.getElementById(elementId);
    if (!el) return;
    
    if (bps < 1024) {
        el.textContent = `${bps.toFixed(0)} B/s`;
    } else if (bps < 1048576) {
        el.textContent = `${(bps / 1024).toFixed(1)} KB/s`;
    } else {
        el.textContent = `${(bps / 1048576).toFixed(1)} MB/s`;
    }
}

// Native lifecycle acknowledgement includes OS permission and service/provider startup.
document.getElementById('vpn-toggle').addEventListener('change', async (event) => {
    const toggle = event.target;
    const connect = toggle.checked;
    toggle.checked = isConnected;
    if (lifecyclePending || routeMutationPending) return;
    if (connect && !activeProfileId) {
        alert('Please select or configure an active profile in the Profiles tab first!');
        return;
    }
    lifecyclePending = true;
    statusEpoch++;
    toggle.disabled = true;
    updateRouteControls();
    document.getElementById('status-dot').className = 'status-dot connecting';
    document.getElementById('status-text').textContent = connect ? 'CONNECTING...' : 'DISCONNECTING...';
    try {
        if (hasNativeBridge()) {
            await nativeAction(connect ? 'connect' : 'disconnect', activeProfileId);
        } else {
            const result = await apiFetch(connect ? '/api/connect' : '/api/disconnect', {
                method: 'POST',
                ...(connect ? { body: JSON.stringify({ profile_id: activeProfileId }) } : {})
            });
            if (result.error) throw new Error(result.error);
        }
    } catch (err) {
        alert(`Failed to ${connect ? 'start' : 'stop'} VPN: ${err.message}`);
    } finally {
        statusEpoch++;
        await pollStatus(true);
        lifecyclePending = false;
        toggle.disabled = false;
        updateRouteControls();
    }
});

// Speed Chart canvas drawing
function drawSpeedChart() {
    const canvas = document.getElementById('speed-chart');
    if (!canvas) return;
    const ctx = canvas.getContext('2d');
    
    // Fit canvas bounds to wrapper CSS layout
    const rect = canvas.getBoundingClientRect();
    canvas.width = rect.width * window.devicePixelRatio;
    canvas.height = rect.height * window.devicePixelRatio;
    ctx.scale(window.devicePixelRatio, window.devicePixelRatio);
    
    const w = rect.width;
    const h = rect.height;
    ctx.clearRect(0, 0, w, h);
    
    // Find maximum speed value in the history for auto-scaling
    const maxVal = Math.max(1024, ...speedHistory.down, ...speedHistory.up);
    
    // Draw grid lines
    ctx.strokeStyle = 'rgba(255,255,255,0.03)';
    ctx.lineWidth = 1;
    for (let i = 1; i <= 3; i++) {
        const y = (h / 4) * i;
        ctx.beginPath();
        ctx.moveTo(0, y);
        ctx.lineTo(w, y);
        ctx.stroke();
    }
    
    // Draw Download path
    drawSpeedLine(ctx, speedHistory.down, w, h, maxVal, 'rgba(0, 240, 255, 0.8)', 'rgba(0, 240, 255, 0.05)');
    // Draw Upload path
    drawSpeedLine(ctx, speedHistory.up, w, h, maxVal, 'rgba(189, 0, 255, 0.8)', 'rgba(189, 0, 255, 0.05)');
}

function drawSpeedLine(ctx, data, w, h, maxVal, strokeColor, fillColor) {
    const step = w / (maxChartPoints - 1);
    ctx.beginPath();
    ctx.moveTo(0, h);
    
    const getPointX = (i) => i * step;
    const getPointY = (val) => h - (val / maxVal) * (h - 20) - 5;
    
    // Draw spline curve
    ctx.lineTo(0, getPointY(data[0]));
    for (let i = 0; i < data.length - 1; i++) {
        const x1 = getPointX(i);
        const y1 = getPointY(data[i]);
        const x2 = getPointX(i + 1);
        const y2 = getPointY(data[i + 1]);
        const xc = (x1 + x2) / 2;
        const yc = (y1 + y2) / 2;
        ctx.quadraticCurveTo(x1, y1, xc, yc);
    }
    ctx.lineTo(getPointX(data.length - 1), getPointY(data[data.length - 1]));
    
    // Draw neon glow by stroking with a wider semi-transparent line first
    ctx.strokeStyle = strokeColor.replace('0.8', '0.2');
    ctx.lineWidth = 6;
    ctx.stroke();
    
    // Stroke the sharp main line
    ctx.strokeStyle = strokeColor;
    ctx.lineWidth = 2.5;
    ctx.stroke();
    
    // Fill underneath
    ctx.lineTo(w, h);
    ctx.lineTo(0, h);
    ctx.fillStyle = fillColor;
    ctx.fill();
}

// Only canonical IPv4 prefixes are actionable; other advertisements remain visible as text.
function canonicalIPv4CIDR(value) {
    if (typeof value !== 'string') return null;
    const match = value.match(/^((?:0|[1-9]\d{0,2})\.(?:0|[1-9]\d{0,2})\.(?:0|[1-9]\d{0,2})\.(?:0|[1-9]\d{0,2}))\/(0|[1-9]\d?)$/);
    if (!match) return null;
    const octets = match[1].split('.').map(Number);
    const prefix = Number(match[2]);
    if (prefix > 32 || octets.some(octet => octet > 255)) return null;
    const address = octets.reduce((result, octet) => ((result << 8) | octet) >>> 0, 0);
    const network = (address & (prefix === 0 ? 0 : (0xffffffff << (32 - prefix)))) >>> 0;
    return [24, 16, 8, 0].map(shift => (network >>> shift) & 255).join('.') + '/' + prefix;
}

function updateNetworkWarnings(warnings) {
    const panel = document.getElementById('network-warnings');
    const list = document.getElementById('network-warning-list');
    const messages = (Array.isArray(warnings) ? warnings : [])
        .filter(warning => warning && typeof warning.message === 'string')
        .map(warning => warning.message);
    const signature = JSON.stringify(messages);
    if (panel.dataset.signature === signature) return;
    panel.dataset.signature = signature;
    list.replaceChildren();
    messages.forEach(message => {
        const item = document.createElement('li');
        item.textContent = message;
        list.appendChild(item);
    });
    panel.hidden = messages.length === 0;
}

// Connected Peers updates and Topology map data
function updatePeersData(statusData) {
    const tbody = document.getElementById('peers-list');
    if (!tbody) return;
    
    const endpoints = statusData.endpoints || [];
    const relays = statusData.relays || [];
    const allPeers = [...endpoints, ...relays];
    
    if (allPeers.length === 0) {
        tbody.innerHTML = `<tr><td colspan="6" class="empty-state">No connected peers. Start the VPN to join the mesh.</td></tr>`;
        mapLinks = [];
        mapNodes = [];
        return;
    }
    
    tbody.replaceChildren();
    allPeers.forEach(peer => {
        const isRelay = relays.includes(peer) || peer.role === 'relay';
        const row = document.createElement('tr');
        function cell(text, className = '') {
            const td = document.createElement('td');
            td.className = className;
            td.textContent = text;
            row.appendChild(td);
            return td;
        }
        const peerId = peer.peer_id || '';
        cell(`${peerId.slice(0, 16)}…`, 'code-area').title = peerId;
        const role = document.createElement('span');
        role.className = `peer-role-badge ${isRelay ? 'relay' : 'endpoint'}`;
        role.textContent = isRelay ? 'Relay' : 'Endpoint';
        cell('').appendChild(role);
        cell(peer.virtual_ip || (isRelay ? 'Relay Node' : '-'), 'code-area');
        const state = document.createElement('span');
        const statusCell = cell('', 'peer-connectivity');
        const connectionType = peer.connection_type;
        const holePunch = peer.hole_punch || {};
        const failed = holePunch.state === 'failed' && connectionType !== 'direct';
        state.className = failed ? 'peer-status-warning' : 'peer-status-active';
        state.textContent = connectionType === 'direct' ? 'Direct'
            : connectionType === 'relayed' ? 'Relayed'
            : connectionType === 'disconnected' ? 'Disconnected' : 'Unknown';
        if (connectionType !== 'direct' && connectionType !== 'relayed') state.className = 'peer-status-inactive';
        statusCell.appendChild(state);
        if (failed || (connectionType === 'relayed' && holePunch.state === 'attempting')) {
            const detail = document.createElement('span');
            detail.className = failed ? 'peer-status-warning peer-connection-detail' : 'peer-connection-detail';
            detail.textContent = failed ? 'Hole punch failed' : 'Hole punching…';
            statusCell.appendChild(detail);
            if (failed && holePunch.error) {
                const reason = document.createElement('span');
                reason.className = 'peer-connection-detail';
                reason.textContent = String(holePunch.error);
                statusCell.appendChild(reason);
            }
        }
        cell(peer.latency_ms >= 0 ? `${peer.latency_ms} ms` : 'N/A', 'code-area');
        const routes = cell('', 'peer-routes');
        const advertised = Array.isArray(peer.advertised_subnets) ? peer.advertised_subnets : [];
        const accepted = new Set((peer.accepted_subnets || []).map(canonicalIPv4CIDR).filter(Boolean));
        if (isRelay) {
            routes.textContent = advertised.length ? advertised.join(', ') : 'Relay (No subnet routes)';
        } else if (!advertised.length) {
            routes.textContent = 'Client (No subnets)';
        } else {
            const rendered = new Set();
            advertised.forEach(value => {
                const cidr = canonicalIPv4CIDR(value);
                const label = cidr || String(value);
                if (rendered.has(label)) return;
                rendered.add(label);
                const chip = document.createElement(cidr ? 'button' : 'span');
                chip.className = `route-chip ${cidr && accepted.has(cidr) ? 'accepted' : 'ignored'}`;
                chip.textContent = label;
                if (cidr) {
                    chip.type = 'button';
                    const ignored = routePolicy.ignored.includes(cidr);
                    chip.setAttribute('aria-pressed', String(!ignored));
                    chip.title = ignored ? 'Allow this CIDR globally (exit routes still need permission)' : 'Ignore this CIDR globally';
                    chip.addEventListener('click', () => {
                        const next = new Set(routePolicy.ignored);
                        if (next.has(cidr)) next.delete(cidr);
                        else next.add(cidr);
                        selectRoutePolicy([...next], routePolicy.acceptExit);
                    });
                } else {
                    chip.title = 'Not a supported IPv4 route';
                }
                routes.appendChild(chip);
            });
        }
        tbody.appendChild(row);
    });
    
    // Update mesh nodes & links for animation
    updateMeshTopology(statusData);
}

// Mesh topology force simulation builder
function updateMeshTopology(statusData) {
    const currentNodesMap = new Map();
    
    // Always include local node
    const localId = statusData.local_peer_id || 'local-node';
    currentNodesMap.set(localId, {
        id: localId,
        label: 'Local Node',
        ip: statusData.virtual_ip || '',
        type: 'local',
        x: mapCenter.x,
        y: mapCenter.y,
        vx: 0,
        vy: 0,
        radius: 12
    });
    
    // Add Endpoints
    const endpoints = statusData.endpoints || [];
    endpoints.forEach(ep => {
        const id = ep.peer_id;
        const exists = mapNodes.find(n => n.id === id);
        currentNodesMap.set(id, {
            id: id,
            label: id.slice(0, 8),
            ip: ep.virtual_ip,
            type: 'endpoint',
            latency: ep.latency_ms,
            // Keep existing position if node already existed to prevent flashing
            x: exists ? exists.x : mapCenter.x + (Math.random() - 0.5) * 100,
            y: exists ? exists.y : mapCenter.y + (Math.random() - 0.5) * 100,
            vx: exists ? exists.vx : 0,
            vy: exists ? exists.vy : 0,
            radius: 8
        });
    });
    
    // Add Relays
    const relays = statusData.relays || [];
    relays.forEach(r => {
        const id = r.peer_id;
        const exists = mapNodes.find(n => n.id === id);
        currentNodesMap.set(id, {
            id: id,
            label: id.slice(0, 8),
            ip: 'Relay',
            type: 'relay',
            latency: r.latency_ms,
            x: exists ? exists.x : mapCenter.x + (Math.random() - 0.5) * 100,
            y: exists ? exists.y : mapCenter.y + (Math.random() - 0.5) * 100,
            vx: exists ? exists.vx : 0,
            vy: exists ? exists.vy : 0,
            radius: 9
        });
    });
    
    // Set nodes list
    mapNodes = Array.from(currentNodesMap.values());
    
    // Rebuild links
    mapLinks = [];
    
    // Connect endpoints and relays to local node
    endpoints.forEach(ep => {
        mapLinks.push({
            source: localId,
            target: ep.peer_id,
            latency: ep.latency_ms,
            type: 'tunnel'
        });
    });
    
    relays.forEach(r => {
        mapLinks.push({
            source: localId,
            target: r.peer_id,
            latency: r.latency_ms,
            type: 'control'
        });
    });
}

function resizeMapCanvas() {
    const canvas = document.getElementById('mesh-canvas');
    if (!canvas) return;
    const parent = canvas.parentNode;
    const width = parent.clientWidth;
    const height = parent.clientHeight;
    
    const targetWidth = Math.floor(width * window.devicePixelRatio);
    const targetHeight = Math.floor(height * window.devicePixelRatio);
    
    if (canvas.width !== targetWidth || canvas.height !== targetHeight) {
        canvas.width = targetWidth;
        canvas.height = targetHeight;
        
        mapCenter = {
            x: width / 2,
            y: height / 2
        };
        
        // Pin local node to center
        const local = mapNodes.find(n => n.type === 'local');
        if (local) {
            local.x = mapCenter.x;
            local.y = mapCenter.y;
        }
    }
}

// Animate Mesh map using simple physics loop
function animateMeshMap(timestamp) {
    // Keep canvas size synchronized dynamically
    resizeMapCanvas();

    const canvas = document.getElementById('mesh-canvas');
    if (!canvas || currentTab !== 'dashboard') {
        requestAnimationFrame(animateMeshMap);
        return;
    }
    
    const ctx = canvas.getContext('2d');
    const w = canvas.width / window.devicePixelRatio;
    const h = canvas.height / window.devicePixelRatio;
    
    // Clear entire canvas backing store to prevent trailing/smearing
    ctx.clearRect(0, 0, canvas.width, canvas.height);
    ctx.save();
    ctx.scale(window.devicePixelRatio, window.devicePixelRatio);
    
    // 1. Apply Forces
    // Center local node
    const local = mapNodes.find(n => n.type === 'local');
    if (local) {
        local.x = mapCenter.x;
        local.y = mapCenter.y;
    }
    
    // Repulsion force between nodes
    for (let i = 0; i < mapNodes.length; i++) {
        const n1 = mapNodes[i];
        if (n1.type === 'local') continue;
        
        // Attraction force to local center node (acting like a spring)
        const dx = mapCenter.x - n1.x;
        const dy = mapCenter.y - n1.y;
        const dist = Math.sqrt(dx * dx + dy * dy);
        const targetDist = n1.type === 'relay' ? 120 : 160;
        
        const force = (dist - targetDist) * 0.03;
        n1.vx += (dx / dist) * force;
        n1.vy += (dy / dist) * force;
        
        // Repel from other nodes
        for (let j = 0; j < mapNodes.length; j++) {
            if (i === j) continue;
            const n2 = mapNodes[j];
            const rx = n1.x - n2.x;
            const ry = n1.y - n2.y;
            const rdist = Math.sqrt(rx * rx + ry * ry) || 1;
            
            if (rdist < 100) {
                const repForce = (100 - rdist) * 0.08;
                n1.vx += (rx / rdist) * repForce;
                n1.vy += (ry / rdist) * repForce;
            }
        }
        
        // Apply friction & boundary limits
        n1.vx *= 0.85;
        n1.vy *= 0.85;
        n1.x += n1.vx;
        n1.y += n1.vy;
        
        // Clamp bounds
        n1.x = Math.max(n1.radius + 10, Math.min(w - n1.radius - 10, n1.x));
        n1.y = Math.max(n1.radius + 10, Math.min(h - n1.radius - 10, n1.y));
    }
    
    // 2. Draw Links
    mapLinks.forEach(link => {
        const sourceNode = mapNodes.find(n => n.id === link.source);
        const targetNode = mapNodes.find(n => n.id === link.target);
        
        if (!sourceNode || !targetNode) return;
        
        // Draw line
        ctx.beginPath();
        ctx.moveTo(sourceNode.x, sourceNode.y);
        ctx.lineTo(targetNode.x, targetNode.y);
        
        if (link.type === 'tunnel') {
            ctx.strokeStyle = 'rgba(0, 240, 255, 0.4)';
            ctx.lineWidth = 2;
            ctx.setLineDash([]);
        } else {
            ctx.strokeStyle = 'rgba(189, 0, 255, 0.4)';
            ctx.lineWidth = 1.5;
            ctx.setLineDash([4, 4]);
        }
        ctx.stroke();
        
        // Draw packet flows (moving dots)
        const t = (timestamp % 2000) / 2000;
        const px = sourceNode.x + (targetNode.x - sourceNode.x) * t;
        const py = sourceNode.y + (targetNode.y - sourceNode.y) * t;
        
        // Draw flow dot glow
        ctx.beginPath();
        ctx.arc(px, py, 5, 0, Math.PI * 2);
        ctx.fillStyle = link.type === 'tunnel' ? 'rgba(0, 240, 255, 0.25)' : 'rgba(189, 0, 255, 0.25)';
        ctx.fill();
        
        // Draw main flow dot
        ctx.beginPath();
        ctx.arc(px, py, 2.5, 0, Math.PI * 2);
        const flowColor = link.type === 'tunnel' ? getCssVar('--accent-cyan', '#00f0ff') : getCssVar('--accent-purple', '#bd00ff');
        ctx.fillStyle = flowColor;
        ctx.fill();
        
        // Draw Latency Pill
        const midX = (sourceNode.x + targetNode.x) / 2;
        const midY = (sourceNode.y + targetNode.y) / 2;
        const latencyText = link.latency >= 0 ? `${link.latency}ms` : 'N/A';
        
        ctx.fillStyle = 'rgba(10, 12, 20, 0.85)';
        ctx.strokeStyle = link.type === 'tunnel' ? 'rgba(0, 240, 255, 0.3)' : 'rgba(189, 0, 255, 0.3)';
        ctx.lineWidth = 1;
        
        const pillW = 42;
        const pillH = 16;
        drawRoundedRect(ctx, midX - pillW/2, midY - pillH/2, pillW, pillH, 4, true, true);
        
        ctx.fillStyle = 'rgba(255, 255, 255, 0.8)';
        ctx.font = `10px ${getCssVar('--font-mono', 'monospace')}`;
        ctx.textAlign = 'center';
        ctx.textBaseline = 'middle';
        ctx.fillText(latencyText, midX, midY + 1);
    });
    ctx.setLineDash([]); // reset
    
    // 3. Draw Nodes
    mapNodes.forEach(node => {
        // Pulse effects
        const pulse = 2 * Math.sin(timestamp / 300);
        
        if (node.type === 'local') {
            const localColor = getCssVar('--accent-cyan', '#00f0ff');
            
            // Soft glow behind local node
            ctx.beginPath();
            ctx.arc(node.x, node.y, node.radius + 6 + pulse/2, 0, Math.PI * 2);
            ctx.fillStyle = 'rgba(0, 240, 255, 0.15)';
            ctx.fill();
            
            // Inner Core
            ctx.beginPath();
            ctx.arc(node.x, node.y, node.radius, 0, Math.PI * 2);
            ctx.fillStyle = localColor;
            ctx.fill();
            
            // Outer Ring
            ctx.beginPath();
            ctx.arc(node.x, node.y, node.radius + 6 + pulse, 0, Math.PI * 2);
            ctx.strokeStyle = 'rgba(0, 240, 255, 0.3)';
            ctx.lineWidth = 1.5;
            ctx.stroke();
        } else if (node.type === 'endpoint') {
            const epColor = getCssVar('--accent-cyan', '#00f0ff');
            
            // Soft glow behind endpoint node
            ctx.beginPath();
            ctx.arc(node.x, node.y, node.radius + 4 + pulse/2, 0, Math.PI * 2);
            ctx.fillStyle = 'rgba(0, 240, 255, 0.12)';
            ctx.fill();
            
            // Node body
            ctx.beginPath();
            ctx.arc(node.x, node.y, node.radius, 0, Math.PI * 2);
            ctx.fillStyle = 'rgba(16, 20, 30, 0.9)';
            ctx.strokeStyle = epColor;
            ctx.lineWidth = 2.5;
            ctx.fill();
            ctx.stroke();
        } else if (node.type === 'relay') {
            const relayColor = getCssVar('--accent-purple', '#bd00ff');
            
            // Soft glow behind relay node
            ctx.save();
            ctx.translate(node.x, node.y);
            ctx.rotate(Math.PI / 4);
            ctx.beginPath();
            const glowSize = node.radius + 4 + pulse/2;
            ctx.rect(-glowSize, -glowSize, glowSize * 2, glowSize * 2);
            ctx.fillStyle = 'rgba(189, 0, 255, 0.12)';
            ctx.fill();
            ctx.restore();
            
            // Node body (Diamond)
            ctx.save();
            ctx.translate(node.x, node.y);
            ctx.rotate(Math.PI / 4);
            ctx.beginPath();
            ctx.rect(-node.radius, -node.radius, node.radius * 2, node.radius * 2);
            ctx.fillStyle = 'rgba(16, 20, 30, 0.9)';
            ctx.strokeStyle = relayColor;
            ctx.lineWidth = 2;
            ctx.fill();
            ctx.stroke();
            ctx.restore();
        }
        
        // Node labels
        ctx.fillStyle = getCssVar('--text-primary', '#f1f5f9');
        ctx.font = `bold 11px ${getCssVar('--font-sans', 'sans-serif')}`;
        ctx.textAlign = 'center';
        ctx.textBaseline = 'top';
        ctx.fillText(node.label, node.x, node.y + node.radius + 6);
        
        ctx.fillStyle = getCssVar('--text-muted', '#64748b');
        ctx.font = `10px ${getCssVar('--font-mono', 'monospace')}`;
        ctx.fillText(node.ip, node.x, node.y + node.radius + 18);
    });
    
    ctx.restore();
    requestAnimationFrame(animateMeshMap);
}

function drawRoundedRect(ctx, x, y, w, h, r, fill = true, stroke = false) {
    ctx.beginPath();
    ctx.moveTo(x + r, y);
    ctx.arcTo(x + w, y, x + w, y + h, r);
    ctx.arcTo(x + w, y + h, x, y + h, r);
    ctx.arcTo(x, y + h, x, y, r);
    ctx.arcTo(x, y, x + w, y, r);
    ctx.closePath();
    if (fill) ctx.fill();
    if (stroke) ctx.stroke();
}

// Profiles Management
async function initProfiles() {
    const listItems = document.getElementById('profiles-list-items');
    const editorCard = document.getElementById('profile-editor-card');
    const form = document.getElementById('profile-form');
    let editorBase = {};
    let editorGeneration = 0;
    let identityReplaced = false;
    const exportButton = document.getElementById('btn-export-profile');
    const importButton = document.getElementById('btn-import-profile');
    const importFile = document.getElementById('import-profile-file');

    function updateSavedActions() {
        const saved = Boolean(document.getElementById('edit-profile-id').value);
        exportButton.disabled = !saved;
        document.getElementById('btn-delete-profile').disabled = !saved;
        document.getElementById('btn-activate-profile').disabled = !saved || document.getElementById('edit-profile-id').value === activeProfileId;
    }

    importButton.addEventListener('click', async () => {
        if (!hasNativeBridge()) {
            importFile.click();
            return;
        }
        importButton.disabled = true;
        try {
            await nativeAction('import-profile', '');
            await loadProfilesList();
            await pollStatus();
        } catch (err) {
            alert(`Unable to import profile: ${err.message}`);
        } finally {
            importButton.disabled = false;
        }
    });

    importFile.addEventListener('change', async () => {
        const file = importFile.files[0];
        if (!file) return;
        importButton.disabled = true;
        try {
            const profile = JSON.parse(await file.text());
            if (!profile || typeof profile !== 'object' || Array.isArray(profile)) {
                throw new Error('The file must contain a profile JSON object.');
            }
            const result = await apiFetch('/api/profiles/import', {
                method: 'POST',
                body: JSON.stringify(profile)
            });
            if (result.error) throw new Error(result.error);
            await loadProfilesList();
            editProfile(result.id);
            await pollStatus();
        } catch (err) {
            alert(`Unable to import profile: ${err.message}`);
        } finally {
            importButton.disabled = false;
            importFile.value = '';
        }
    });

    exportButton.addEventListener('click', async () => {
        const id = document.getElementById('edit-profile-id').value;
        if (!id) return;
        if (!confirm('This export contains private credentials. Store it securely and share only with trusted recipients. Export the saved profile?')) return;
        exportButton.disabled = true;
        try {
            if (hasNativeBridge()) {
                await nativeAction('export-profile', id);
            } else {
                const response = await fetch(`/api/profiles/export?id=${encodeURIComponent(id)}`);
                if (!response.ok) throw new Error(await response.text() || response.statusText);
                const blob = await response.blob();
                const disposition = response.headers.get('Content-Disposition') || '';
                const filename = disposition.match(/filename="([^"]+)"/)?.[1] || 'profile.p2pvpn';
                const link = document.createElement('a');
                const url = URL.createObjectURL(blob);
                link.href = url;
                link.download = filename.replace(/[\\/:*?"<>|\x00-\x1f]/g, '_');
                document.body.appendChild(link);
                link.click();
                link.remove();
                setTimeout(() => URL.revokeObjectURL(url), 1000);
            }
        } catch (err) {
            alert(`Unable to export profile: ${err.message}`);
        } finally {
            updateSavedActions();
        }
    });
    
    // Refresh List
    async function loadProfilesList() {
        const data = await apiFetch('/api/profiles');
        if (data.error) {
            alert(`Unable to load profiles: ${data.error}`);
            return;
        }
        profiles = data.profiles || [];
        
        listItems.innerHTML = '';
        if (profiles.length === 0) {
            listItems.innerHTML = `<div class="empty-state">No saved profiles. Click add to configure.</div>`;
            editorCard.style.display = 'none';
            return;
        }
        
        profiles.forEach(p => {
            const isProfileActive = p.id === activeProfileId;
            
            const div = document.createElement('div');
            div.className = `profile-item ${p.id === document.getElementById('edit-profile-id').value ? 'active' : ''}`;
            div.innerHTML = `
                <div class="profile-item-info">
                    <h4>${escapeHTML(p.name)}</h4>
                    <span>${escapeHTML(p.mode)} &bull; ${escapeHTML(p.cluster_id)}</span>
                </div>
                ${isProfileActive ? `<span class="profile-active-tag">Active</span>` : ''}
            `;
            div.addEventListener('click', () => editProfile(p.id));
            listItems.appendChild(div);
        });
    }
    
    function updateModeVisibility(mode) {
        const relay = mode === 'relay';
        document.getElementById('p-divider-vpn').hidden = relay;
        for (const [group, input] of [['p-group-tunip', 'p-tunip'], ['p-group-datakey', 'p-datakey']]) {
            document.getElementById(group).hidden = relay;
            document.getElementById(input).disabled = relay;
        }
        const advertiseToggle = document.getElementById('p-enable-advertise');
        document.getElementById('p-group-enable-advertise').hidden = relay;
        advertiseToggle.disabled = relay;
        const showAdvertise = !relay && advertiseToggle.checked;
        document.getElementById('p-group-advertise').hidden = !showAdvertise;
        document.getElementById('p-advertise').disabled = !showAdvertise;
        document.getElementById('p-group-masquerade').hidden = !showAdvertise;
        document.getElementById('p-masquerade').disabled = !showAdvertise || document.getElementById('p-dryrun').checked;
    }
    
    function editProfile(id) {
        const p = profiles.find(x => x.id === id);
        if (!p) return;
        editorBase = JSON.parse(JSON.stringify(p));
        editorGeneration++;
        identityReplaced = false;
        
        // Highlight active list item
        document.querySelectorAll('.profile-item').forEach(el => el.classList.remove('active'));
        
        const activeBtn = document.getElementById('btn-activate-profile');
        if (activeBtn) {
            if (p.id === activeProfileId) {
                activeBtn.textContent = 'Active';
                activeBtn.disabled = true;
                activeBtn.className = 'btn btn-outline btn-sm';
            } else {
                activeBtn.textContent = 'Use Profile';
                activeBtn.disabled = false;
                activeBtn.className = 'btn btn-success btn-sm';
            }
        }
        
        document.getElementById('edit-profile-id').value = p.id;
        document.getElementById('editor-title').textContent = `Edit Profile: ${p.name}`;
        
        document.getElementById('p-name').value = p.name;
        document.getElementById('p-mode').value = p.mode;
        document.getElementById('p-enable-advertise').checked = Boolean(p.advertise?.trim());
        document.getElementById('p-masquerade').checked = p.masquerade === true;
        document.getElementById('p-cluster').value = p.cluster_id;
        document.getElementById('p-port').value = p.port || '';
        document.getElementById('p-dryrun').checked = p.dry_run;
        updateModeVisibility(p.mode);
        document.getElementById('p-tunip').value = p.tun_ip || '';
        document.getElementById('p-advertise').value = p.advertise || '';
        document.getElementById('p-datakey').value = p.data_key || '';
        document.getElementById('p-identity').value = p.identity_path || '';
        document.getElementById('p-ca-key').value = p.ca_key_path || '';
        document.getElementById('p-ca-key-content').value = p.ca_key_content || '';
        document.getElementById('p-sig-content').value = p.node_sig_content || '';
        document.getElementById('p-allowed-peers').value = p.allowed_peers_path || '';
        document.getElementById('p-relays').value = p.relay_addrs ? p.relay_addrs.join('\n') : '';
        
        // Hide Peer ID display until loaded
        document.querySelector('.peer-id-display').style.display = 'none';
        
        editorCard.style.display = 'block';
        updateSavedActions();
        document.getElementById('identity-path-info').textContent = p.identity_key_content
            ? 'This profile retains an inline private identity, which takes precedence over the path.'
            : p.identity_path || "Blank uses the server's private sandbox identity.";
        
        // Auto-refresh Peer ID info for the profile key path
        fetchIdentityPeerId();
    }
    
    // Fetch Peer ID for the active identity path
    async function fetchIdentityPeerId(showErrors = false) {
        const input = document.getElementById('p-identity');
        const path = input.value.trim();
        const generation = editorGeneration;
        if (editorBase.identity_key_content && !identityReplaced && path === (editorBase.identity_path || '')) {
            document.querySelector('.peer-id-display').style.display = 'none';
            document.getElementById('identity-path-info').textContent = 'Inline private identity retained; its Peer ID is shown in status when connected.';
            return;
        }
        const res = await apiFetch('/api/identities/info', {
            method: 'POST',
            body: JSON.stringify({ path })
        });
        if (generation !== editorGeneration || input.value.trim() !== path) return;
        const box = document.querySelector('.peer-id-display');
        if (res.peer_id) {
            document.getElementById('config-peer-id').textContent = res.peer_id;
            box.style.display = 'flex';
            document.getElementById('identity-path-info').textContent = res.path || path;
        } else {
            box.style.display = 'none';
            if (showErrors) alert(`Unable to read identity: ${res.error || 'No Peer ID returned.'}`);
        }
    }
    
    document.getElementById('btn-refresh-peerid').addEventListener('click', () => fetchIdentityPeerId(true));
    document.getElementById('p-identity').addEventListener('input', () => {
        document.querySelector('.peer-id-display').style.display = 'none';
    });
    document.getElementById('p-enable-advertise').addEventListener('change', () => {
        updateModeVisibility(document.getElementById('p-mode').value);
    });
    document.getElementById('p-dryrun').addEventListener('change', () => {
        updateModeVisibility(document.getElementById('p-mode').value);
    });
    
    document.getElementById('p-mode').addEventListener('change', (e) => {
        updateModeVisibility(e.target.value);
    });
    
    // Copy config Peer ID helper
    document.getElementById('btn-copy-config-peerid').addEventListener('click', () => {
        const code = document.getElementById('config-peer-id').textContent;
        navigator.clipboard.writeText(code);
        const btn = document.getElementById('btn-copy-config-peerid');
        btn.textContent = 'Copied!';
        setTimeout(() => btn.textContent = 'Copy', 1500);
    });
    
    // Generate new identity file
    document.getElementById('btn-gen-identity').addEventListener('click', async () => {
        const path = document.getElementById('p-identity').value.trim();
        const generation = editorGeneration;
        if (!confirm(`Generate a new identity key at ${path ? `"${path}"` : 'the default sandbox path'}? This replaces any existing key there.`)) {
            return;
        }
        
        const res = await apiFetch('/api/identities/generate', {
            method: 'POST',
            body: JSON.stringify({ path: path })
        });
        
        if (generation !== editorGeneration || document.getElementById('p-identity').value.trim() !== path) return;
        if (res.error) {
            alert(`Error generating identity key: ${res.error}`);
        } else {
            identityReplaced = true;
            document.getElementById('p-identity').value = res.path || path;
            document.getElementById('identity-path-info').textContent = res.path || path;
            document.getElementById('config-peer-id').textContent = res.peer_id;
            document.querySelector('.peer-id-display').style.display = 'flex';
        }
    });
    
    // Generate pre-shared key GCM helper
    document.getElementById('btn-gen-datakey').addEventListener('click', () => {
        const key = generateHexKey(32);
        document.getElementById('p-datakey').value = key;
    });
    
    function generateHexKey(bytes) {
        const chars = '0123456789abcdef';
        let res = '';
        for (let i = 0; i < bytes * 2; i++) {
            res += chars[Math.floor(Math.random() * 16)];
        }
        return res;
    }
    
    // Save Form
    form.addEventListener('submit', async (e) => {
        e.preventDefault();
        if (routeMutationPending || lifecyclePending) {
            alert('Wait for the current VPN or route change to finish before saving.');
            return;
        }
        
        const id = document.getElementById('edit-profile-id').value;
        const relaysText = document.getElementById('p-relays').value;
        const relay_addrs = relaysText.split('\n')
            .map(s => s.trim())
            .filter(s => s !== '');
            
        const mode = document.getElementById('p-mode').value;
        const payload = {
            ...editorBase,
            ...(id ? profiles.find(profile => profile.id === id) : {}),
            id: id,
            name: document.getElementById('p-name').value.trim(),
            mode: mode,
            cluster_id: document.getElementById('p-cluster').value.trim(),
            port: parseInt(document.getElementById('p-port').value) || 0,
            dry_run: document.getElementById('p-dryrun').checked,
            tun_ip: mode === 'relay' ? '' : document.getElementById('p-tunip').value.trim(),
            advertise: mode === 'relay' || !document.getElementById('p-enable-advertise').checked ? '' : document.getElementById('p-advertise').value.trim(),
            masquerade: mode === 'endpoint' && document.getElementById('p-enable-advertise').checked && !document.getElementById('p-dryrun').checked && document.getElementById('p-masquerade').checked,
            data_key: mode === 'relay' ? '' : document.getElementById('p-datakey').value.trim(),
            identity_path: document.getElementById('p-identity').value.trim(),
            ca_key_path: document.getElementById('p-ca-key').value.trim(),
            ca_key_content: document.getElementById('p-ca-key-content').value.trim(),
            node_sig_content: document.getElementById('p-sig-content').value.trim(),
            allowed_peers_path: document.getElementById('p-allowed-peers').value.trim(),
            relay_addrs: relay_addrs
        };
        if (identityReplaced || payload.identity_path !== (editorBase.identity_path || '')) {
            payload.identity_key_content = '';
        }
        
        routeMutationPending = true;
        statusEpoch++;
        updateRouteControls();
        try {
            const res = await apiFetch('/api/profiles', {
                method: 'POST',
                body: JSON.stringify(payload)
            });
            if (res.error) throw new Error(res.error);
            await loadProfilesList();
            editProfile(res.id);
        } catch (err) {
            alert(`Error saving profile: ${err.message}`);
        } finally {
            statusEpoch++;
            await pollStatus(true);
            routeMutationPending = false;
            updateRouteControls();
        }
    });
    
    // New Profile Trigger
    document.getElementById('btn-new-profile').addEventListener('click', () => {
        document.getElementById('edit-profile-id').value = '';
        document.getElementById('editor-title').textContent = 'Create New Profile';
        form.reset();
        editorBase = {};
        editorGeneration++;
        identityReplaced = false;
        updateSavedActions();
        
        // Generate defaults
        document.getElementById('p-name').value = 'New Profile';
        document.getElementById('p-mode').value = 'endpoint';
        updateModeVisibility('endpoint');
        document.getElementById('p-cluster').value = 'my-vpn-cluster';
        document.getElementById('p-identity').value = '';
        document.getElementById('p-advertise').value = '';
        document.getElementById('p-enable-advertise').checked = false;
        document.getElementById('identity-path-info').textContent = "Blank uses the server's private sandbox identity.";
        document.getElementById('p-dryrun').checked = false;
        document.getElementById('p-masquerade').checked = false;
        
        document.querySelector('.peer-id-display').style.display = 'none';
        editorCard.style.display = 'block';
    });
    
    // Delete Profile
    document.getElementById('btn-delete-profile').addEventListener('click', async () => {
        const id = document.getElementById('edit-profile-id').value;
        if (!id) return;
        if (routeMutationPending || lifecyclePending) {
            alert('Wait for the current VPN or route change to finish before deleting.');
            return;
        }
        
        if (!confirm('Are you sure you want to delete this profile?')) return;
        
        routeMutationPending = true;
        statusEpoch++;
        updateRouteControls();
        try {
            const res = await apiFetch(`/api/profiles?id=${encodeURIComponent(id)}`, {
                method: 'DELETE'
            });
            if (res.error) throw new Error(res.error);
            document.getElementById('edit-profile-id').value = '';
            editorGeneration++;
            editorBase = {};
            editorCard.style.display = 'none';
            updateSavedActions();
            await loadProfilesList();
        } catch (err) {
            alert(`Error deleting profile: ${err.message}`);
        } finally {
            statusEpoch++;
            await pollStatus(true);
            routeMutationPending = false;
            updateRouteControls();
        }
    });
    
    // Clone Profile
    document.getElementById('btn-clone-profile').addEventListener('click', () => {
        const source = profiles.find(profile => profile.id === document.getElementById('edit-profile-id').value);
        editorBase = { ...editorBase, ...source };
        editorGeneration++;
        document.getElementById('edit-profile-id').value = '';
        document.getElementById('p-name').value = `${document.getElementById('p-name').value} (Copy)`;
        document.getElementById('editor-title').textContent = 'Create New Profile';
        updateSavedActions();
    });
    
    // Activate Profile
    document.getElementById('btn-activate-profile').addEventListener('click', async () => {
        const id = document.getElementById('edit-profile-id').value;
        if (routeMutationPending || lifecyclePending) {
            alert('Wait for the current VPN or route change to finish before selecting a profile.');
            return;
        }
        if (!id) return;
        
        routeMutationPending = true;
        statusEpoch++;
        updateRouteControls();
        try {
            const res = await apiFetch('/api/profiles/active', {
                method: 'POST',
                body: JSON.stringify({ profile_id: id })
            });
            if (res.error) throw new Error(res.error);
            await loadProfilesList();
        } catch (err) {
            alert(`Error activating profile: ${err.message}`);
        } finally {
            statusEpoch++;
            await pollStatus(true);
            routeMutationPending = false;
            updateRouteControls();
            editProfile(id);
        }
    });
    
    // Initial Load
    await loadProfilesList();
}

// PKI CA Operations
function initPKI() {
    // Generate CA Keys
    document.getElementById('btn-generate-ca').addEventListener('click', async () => {
        const dir = document.getElementById('ca-dir').value.trim();
        const box = document.getElementById('ca-result');
        
        box.style.display = 'block';
        box.innerHTML = '<i>Generating cryptographic authority keys, please wait...</i>';
        
        const res = await apiFetch('/api/pki/generate-ca', {
            method: 'POST',
            body: JSON.stringify({ output_dir: dir })
        });
        
        if (res.error) {
            box.innerHTML = `<span style="color: var(--accent-red)">❌ Error: ${escapeHTML(res.error)}</span>`;
        } else {
            box.innerHTML = `
                <span style="color: var(--accent-green)">✅ Success! CA Key Pair generated.</span>
                <p style="margin-top: 8px; font-size: 13px;">
                    Public Key: <code>${escapeHTML(res.ca_pub_path)}</code><br>
                    Private Key: <code>${escapeHTML(res.ca_key_path)}</code>
                </p>
                <small style="color: var(--text-muted); display: block; margin-top: 4px;">Keep ca.key secure. Distribute ca.pub to nodes to enforce signature validation.</small>
            `;
        }
    });
    
    // Sign Peer ID
    const signForm = document.getElementById('pki-sign-form');
    const signResult = document.getElementById('sign-result');
    const sigContent = document.getElementById('sig-pem-content');
    
    signForm.addEventListener('submit', async (e) => {
        e.preventDefault();
        
        signResult.style.display = 'none';
        
        const payload = {
            ca_priv_path: document.getElementById('sign-ca-priv').value.trim(),
            peer_id: document.getElementById('sign-peer-id').value.trim(),
            virtual_ip: document.getElementById('sign-virtual-ip').value.trim()
        };
        
        const res = await apiFetch('/api/pki/sign', {
            method: 'POST',
            body: JSON.stringify(payload)
        });
        
        if (res.error) {
            alert(`Error signing Peer ID: ${res.error}`);
        } else {
            sigContent.textContent = res.signature;
            signResult.style.display = 'block';
        }
    });
    
    // Copy signature helper
    document.getElementById('btn-copy-sig').addEventListener('click', () => {
        navigator.clipboard.writeText(sigContent.textContent);
        const btn = document.getElementById('btn-copy-sig');
        btn.textContent = 'Copied!';
        setTimeout(() => btn.textContent = 'Copy Signature PEM', 1500);
    });
}

// Logs Server-Sent Events SSE integration
function initLogs() {
    const logOutput = document.getElementById('log-output');
    const clearBtn = document.getElementById('btn-clear-logs');
    const autoscrollChk = document.getElementById('autoscroll-logs');
    
    clearBtn.addEventListener('click', () => {
        logOutput.textContent = '';
    });
    
    // Start SSE Event Source for Logs
    logEventSource = new EventSource('/api/logs');
    
    logEventSource.onmessage = (event) => {
        // Append raw log message
        const line = document.createElement('div');
        
        // Colorize lines depending on content
        let color = '#cbd5e1'; // default
        const text = event.data;
        
        if (text.includes('❌') || text.includes('FATAL') || text.includes('failed')) {
            color = '#f87171'; // red
        } else if (text.includes('⚠️') || text.includes('WARNING')) {
            color = '#fbbf24'; // yellow
        } else if (text.includes('✅') || text.includes('success')) {
            color = '#34d399'; // green
        } else if (text.includes('🤝') || text.includes('Stream') || text.includes('Reader')) {
            color = '#60a5fa'; // blue
        } else if (text.includes('🔒') || text.includes('🛡️')) {
            color = '#a78bfa'; // purple
        }
        
        line.style.color = color;
        line.textContent = text;
        
        logOutput.appendChild(line);
        
        // Auto scroll if checked
        if (autoscrollChk.checked) {
            const container = logOutput.parentNode;
            container.scrollTop = container.scrollHeight;
        }
    };
    
    logEventSource.onerror = (err) => {
        console.error('SSE Logs connection error:', err);
    };
}

// UI Utilities
function escapeHTML(str) {
    if (!str) return '';
    return str.replace(/[&<>'"]/g, 
        tag => ({
            '&': '&amp;',
            '<': '&lt;',
            '>': '&gt;',
            "'": '&#39;',
            '"': '&quot;'
        }[tag] || tag)
    );
}
