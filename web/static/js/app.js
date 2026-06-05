// PacketForge SOC Dashboard JavaScript App Core

// Country Geolocation Registry for Map Coordinates
const COUNTRY_COORDS = {
    "Russia": [55.7558, 37.6173],
    "China": [39.9042, 116.4074],
    "Germany": [50.1109, 8.6821],
    "United States": [37.7749, -122.4194],
    "United Kingdom": [51.5074, -0.1278],
    "Brazil": [-23.5505, -46.6333],
    "Netherlands": [52.3676, 4.9041]
};

class PacketForgeApp {
    constructor() {
        this.token = localStorage.getItem('packetforge_token') || null;
        this.user = null;
        this.isCapturing = false;
        
        // SSE connection
        this.eventSource = null;
        
        // Data states
        this.packets = [];
        this.alerts = [];
        this.activeTab = 'live-dashboard';
        
        // Map and Charts refs
        this.map = null;
        this.mapMarkers = {};
        this.charts = {
            protocol: null,
            bandwidth: null,
            talkers: null
        };
        this.bandwidthData = [];
        this.bandwidthLabels = [];
        
        // Polling thread timer
        this.statusPoller = null;
        
        this.init();
    }
    
    async init() {
        this.setupAuthHandlers();
        this.setupSidebarHandlers();
        
        if (this.token) {
            const valid = await this.validateSession();
            if (valid) {
                this.showConsole();
            } else {
                this.logout();
            }
        }
    }
    
    // --- AUTHENTICATION MODULE ---
    
    setupAuthHandlers() {
        const tabLogin = document.getElementById('tab-login');
        const tabRegister = document.getElementById('tab-register');
        const registerFields = document.querySelectorAll('.register-only');
        const submitBtn = document.getElementById('auth-submit-btn');
        let mode = 'login';
        
        tabLogin.addEventListener('click', () => {
            tabLogin.classList.add('active');
            tabRegister.classList.remove('active');
            registerFields.forEach(el => el.classList.add('hidden'));
            submitBtn.textContent = 'Access Console';
            mode = 'login';
        });
        
        tabRegister.addEventListener('click', () => {
            tabRegister.classList.add('active');
            tabLogin.classList.remove('active');
            registerFields.forEach(el => el.classList.remove('hidden'));
            submitBtn.textContent = 'Register Account';
            mode = 'register';
        });
        
        document.getElementById('auth-form').addEventListener('submit', async (e) => {
            e.preventDefault();
            const username = document.getElementById('auth-username').value;
            const password = document.getElementById('auth-password').value;
            
            this.showLoading(true, mode === 'login' ? 'Authenticating...' : 'Registering...');
            
            try {
                if (mode === 'register') {
                    const role = document.getElementById('auth-role').value;
                    const res = await fetch('/api/auth/register', {
                        method: 'POST',
                        headers: { 'Content-Type': 'application/json' },
                        body: JSON.stringify({ username, password, role })
                    });
                    const data = await res.json();
                    if (data.error) throw new Error(data.error);
                    
                    this.showNotification('Registration successful! Please sign in.', 'success');
                    tabLogin.click();
                } else {
                    const res = await fetch('/api/auth/login', {
                        method: 'POST',
                        headers: { 'Content-Type': 'application/json' },
                        body: JSON.stringify({ username, password })
                    });
                    const data = await res.json();
                    if (data.error) throw new Error(data.error);
                    
                    this.token = data.token;
                    this.user = data.user;
                    localStorage.setItem('packetforge_token', data.token);
                    this.showConsole();
                    this.showNotification('Access Granted. Welcome to PacketForge.', 'success');
                }
            } catch (err) {
                this.showNotification(err.message, 'error');
            } finally {
                this.showLoading(false);
            }
        });
        
        document.getElementById('logout-btn').addEventListener('click', () => this.logout());
    }
    
    async validateSession() {
        try {
            const res = await fetch('/api/auth/profile', {
                headers: { 'Authorization': `Bearer ${this.token}` }
            });
            if (res.status === 200) {
                const data = await res.json();
                this.user = data.user;
                return true;
            }
            return false;
        } catch {
            return false;
        }
    }
    
    showConsole() {
        document.getElementById('auth-overlay').classList.remove('show');
        document.getElementById('app-container').classList.remove('hidden');
        document.getElementById('username-display').textContent = this.user.username;
        document.getElementById('user-role-badge').textContent = this.user.role;
        
        // Hide elements if Viewer role
        if (this.user.role === 'Viewer') {
            document.getElementById('start-btn').disabled = true;
            document.getElementById('stop-btn').disabled = true;
            document.getElementById('pcap-drop-zone').style.pointerEvents = 'none';
            document.getElementById('pcap-select-btn').disabled = true;
            document.getElementById('generate-report-btn').disabled = true;
        }
        
        this.initDashboard();
    }
    
    logout() {
        this.token = null;
        this.user = null;
        localStorage.removeItem('packetforge_token');
        this.stopPacketStream();
        if (this.statusPoller) clearInterval(this.statusPoller);
        
        document.getElementById('app-container').classList.add('hidden');
        document.getElementById('auth-overlay').classList.add('show');
    }
    
    // --- SIDEBAR NAVIGATION MODULE ---
    
    setupSidebarHandlers() {
        const navItems = document.querySelectorAll('.nav-item');
        const sections = document.querySelectorAll('.tab-section');
        
        navItems.forEach(item => {
            item.addEventListener('click', () => {
                const targetTab = item.dataset.tab;
                
                navItems.forEach(nav => nav.classList.remove('active'));
                item.classList.add('active');
                
                sections.forEach(sec => sec.classList.remove('active'));
                document.getElementById(`${targetTab}-section`).classList.add('active');
                
                this.activeTab = targetTab;
                
                // Update Workspace Titles
                const titleMap = {
                    'live-dashboard': ['Live SOC Console', 'Real-time packet sniffing and network security dashboard'],
                    'threat-alerts': ['Threat Alerts (IDS)', 'Intrusion signatures matching MITRE ATT&CK tactics'],
                    'pcap-analyzer': ['PCAP File Analyzer', 'Deconstruct Wireshark capture records'],
                    'threat-hunting': ['Threat Hunting', 'Query signatures and correlate traffic indicators'],
                    'asset-inventory': ['Asset Inventory', 'Track networked systems and listening server ports'],
                    'reports-exports': ['Reports & Exports', 'Compile summaries and download packet flows']
                };
                
                const [title, subtitle] = titleMap[targetTab] || ['Console', 'PacketForge NTA'];
                document.getElementById('page-title').textContent = title;
                document.getElementById('page-subtitle').textContent = subtitle;
                
                // Tab specific triggers
                if (targetTab === 'asset-inventory') this.loadAssets();
                if (targetTab === 'threat-alerts') this.loadThreatAlerts();
                if (targetTab === 'reports-exports') this.loadReports();
            });
        });
    }
    
    // --- INITIALIZERS & POLLERS ---
    
    initDashboard() {
        this.initMap();
        this.initCharts();
        this.loadInterfaces();
        this.setupControlListeners();
        this.setupPcapDropZone();
        this.setupHuntingHandlers();
        this.setupReportsHandlers();
        
        // Start status poller
        this.loadStatus();
        this.statusPoller = setInterval(() => this.loadStatus(), 3000);
    }
    
    initMap() {
        if (this.map) return;
        
        // Initial coordinate [20, 0] zoom 2
        this.map = L.map('attack-map', {
            zoomControl: true,
            attributionControl: false
        }).setView([20, 0], 2);
        
        // CartoDB Dark Matter tile server matching theme
        L.tileLayer('https://{s}.basemaps.cartocdn.com/dark_all/{z}/{x}/{y}{r}.png', {
            maxZoom: 19
        }).addTo(this.map);
    }
    
    initCharts() {
        const themeColors = ['#00d2ff', '#8b5cf6', '#10b981', '#f59e0b', '#ef4444', '#ec4899', '#6b7280'];
        
        // 1. Protocol Chart
        const ctxProto = document.getElementById('protocolChart').getContext('2d');
        this.charts.protocol = new Chart(ctxProto, {
            type: 'doughnut',
            data: {
                labels: ['TCP', 'UDP', 'DNS', 'ICMP', 'HTTP', 'HTTPS', 'Others'],
                datasets: [{
                    data: [0, 0, 0, 0, 0, 0, 0],
                    backgroundColor: themeColors,
                    borderWidth: 1,
                    borderColor: 'rgba(255, 255, 255, 0.08)'
                }]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                plugins: {
                    legend: {
                        position: 'right',
                        labels: { color: '#9ca3af', font: { family: 'Outfit' } }
                    }
                }
            }
        });
        
        // 2. Bandwidth Line Chart
        const ctxBand = document.getElementById('bandwidthChart').getContext('2d');
        this.charts.bandwidth = new Chart(ctxBand, {
            type: 'line',
            data: {
                labels: [],
                datasets: [{
                    label: 'Packets Count',
                    data: [],
                    borderColor: '#00d2ff',
                    backgroundColor: 'rgba(0, 210, 255, 0.05)',
                    fill: true,
                    tension: 0.3,
                    borderWidth: 2
                }]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                scales: {
                    x: { grid: { color: 'rgba(255,255,255,0.03)' }, ticks: { color: '#6b7280' } },
                    y: { grid: { color: 'rgba(255,255,255,0.03)' }, ticks: { color: '#6b7280' } }
                },
                plugins: {
                    legend: { display: false }
                }
            }
        });
        
        // 3. Top Talkers Bar Chart
        const ctxTalk = document.getElementById('talkersChart').getContext('2d');
        this.charts.talkers = new Chart(ctxTalk, {
            type: 'bar',
            data: {
                labels: [],
                datasets: [{
                    data: [],
                    backgroundColor: '#8b5cf6',
                    borderRadius: 6
                }]
            },
            options: {
                indexAxis: 'y',
                responsive: true,
                maintainAspectRatio: false,
                scales: {
                    x: { grid: { color: 'rgba(255,255,255,0.03)' }, ticks: { color: '#6b7280' } },
                    y: { grid: { color: 'none' }, ticks: { color: '#9ca3af' } }
                },
                plugins: {
                    legend: { display: false }
                }
            }
        });
    }
    
    // --- CONTROL HANDLERS MODULE ---
    
    async loadInterfaces() {
        try {
            const res = await fetch('/api/interfaces', {
                headers: { 'Authorization': `Bearer ${this.token}` }
            });
            const data = await res.json();
            if (data.error) throw new Error(data.error);
            
            const select = document.getElementById('interface-select');
            select.innerHTML = '<option value="">Select interface...</option>';
            data.interfaces.forEach(i => {
                const opt = document.createElement('option');
                opt.value = i.name;
                opt.textContent = `${i.name} (${i.ip})`;
                select.appendChild(opt);
            });
        } catch (err) {
            this.showNotification('Error loading interfaces: ' + err.message, 'error');
        }
    }
    
    setupControlListeners() {
        document.getElementById('start-btn').addEventListener('click', () => this.startSniffing());
        document.getElementById('stop-btn').addEventListener('click', () => this.stopSniffing());
        document.getElementById('clear-btn').addEventListener('click', () => this.clearLocalMetrics());
    }
    
    async startSniffing() {
        const interfaceName = document.getElementById('interface-select').value;
        const protocol = document.getElementById('protocol-filter').value;
        const packetLimit = document.getElementById('packet-limit').value || 0;
        
        if (!interfaceName) {
            this.showNotification('Please select a network interface', 'error');
            return;
        }
        
        this.showLoading(true, 'Starting capture engine...');
        try {
            const res = await fetch('/api/start', {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json',
                    'Authorization': `Bearer ${this.token}`
                },
                body: JSON.stringify({ interface: interfaceName, protocol, packet_count: packetLimit })
            });
            const data = await res.json();
            if (data.error) throw new Error(data.error);
            
            this.isCapturing = true;
            this.updateControlButtons();
            this.startPacketStream();
            this.showNotification('Sniffing engine active.', 'success');
        } catch (err) {
            this.showNotification(err.message, 'error');
        } finally {
            this.showLoading(false);
        }
    }
    
    async stopSniffing() {
        this.showLoading(true, 'Stopping capture engine...');
        try {
            const res = await fetch('/api/stop', {
                method: 'POST',
                headers: { 'Authorization': `Bearer ${this.token}` }
            });
            const data = await res.json();
            if (data.error) throw new Error(data.error);
            
            this.isCapturing = false;
            this.updateControlButtons();
            this.stopPacketStream();
            this.showNotification('Sniffing engine halted.', 'success');
        } catch (err) {
            this.showNotification(err.message, 'error');
        } finally {
            this.showLoading(false);
        }
    }
    
    clearLocalMetrics() {
        this.packets = [];
        document.getElementById('live-packets-body').innerHTML = `
            <tr><td colspan="7" class="text-center text-muted italic">Logs cleared. Start capture to capture packets.</td></tr>
        `;
        document.getElementById('stats-total-packets').textContent = '0';
        document.getElementById('stats-threats').textContent = '0';
        document.getElementById('stats-flows').textContent = '0';
        
        // Reset Map Markers
        Object.values(this.mapMarkers).forEach(m => this.map.removeLayer(m));
        this.mapMarkers = {};
        
        this.showNotification('Dashboard statistics reset locally.', 'success');
    }
    
    updateControlButtons() {
        document.getElementById('start-btn').disabled = this.isCapturing || this.user.role === 'Viewer';
        document.getElementById('stop-btn').disabled = !this.isCapturing || this.user.role === 'Viewer';
    }
    
    // --- REALTIME SSE STREAMING MODULE ---
    
    startPacketStream() {
        this.stopPacketStream();
        
        this.eventSource = new EventSource(`/api/packets/stream?token=${this.token}`);
        
        this.eventSource.addEventListener('packet', (e) => {
            const pkt = JSON.parse(e.data);
            this.addPacketRow(pkt);
            this.updateMapMarker(pkt);
        });
        
        this.eventSource.addEventListener('alert', (e) => {
            const alert = JSON.parse(e.data);
            this.addAlertNotification(alert);
        });
        
        this.eventSource.addEventListener('system', (e) => {
            const data = JSON.parse(e.data);
            if (data.status === 'connected') {
                console.log('SSE Stream established.');
            }
        });
        
        this.eventSource.onerror = (err) => {
            console.error('SSE Error:', err);
            if (this.isCapturing) {
                // Attempt reconnect
                setTimeout(() => this.startPacketStream(), 3000);
            }
        };
    }
    
    stopPacketStream() {
        if (this.eventSource) {
            this.eventSource.close();
            this.eventSource = null;
        }
    }
    
    addPacketRow(pkt) {
        const tbody = document.getElementById('live-packets-body');
        
        // Clear placeholder if first packet
        if (tbody.children.length === 1 && tbody.children[0].cells.length === 1) {
            tbody.innerHTML = '';
        }
        
        const tr = document.createElement('tr');
        tr.className = 'new-row';
        
        const badgeClass = `protocol-badge protocol-${pkt.protocol.toLowerCase()}`;
        const sourcePort = pkt.source_port ? `:${pkt.source_port}` : '';
        const destPort = pkt.dest_port ? `:${pkt.dest_port}` : '';
        
        tr.innerHTML = `
            <td><code>${pkt.timestamp}</code></td>
            <td><span class="${badgeClass}">${pkt.protocol}</span></td>
            <td><code>${pkt.source_ip}${sourcePort}</code></td>
            <td><code>${pkt.dest_ip}${destPort}</code></td>
            <td>${pkt.length} B</td>
            <td>${pkt.country || 'N/A'}</td>
            <td><code title="${pkt.info}">${pkt.info || ''}</code></td>
        `;
        
        tbody.insertBefore(tr, tbody.firstChild);
        
        // Truncate to limit DOM load
        if (tbody.children.length > 100) {
            tbody.removeChild(tbody.lastChild);
        }
        
        // Auto-scroll logic
        if (document.getElementById('auto-scroll').checked) {
            document.querySelector('.table-scrollable').scrollTop = 0;
        }
    }
    
    updateMapMarker(pkt) {
        const country = pkt.country;
        if (!country || country === "Private Network" || country === "Unknown") return;
        
        const coords = COUNTRY_COORDS[country];
        if (!coords) return;
        
        if (this.mapMarkers[country]) {
            // Already pinned, change description/popup content
            this.mapMarkers[country].setPopupContent(`
                <div class="map-popup">
                    <strong>${country}</strong>
                    <br/>Recent Traffic from: ${pkt.source_ip}
                    <br/>Volume: ${pkt.length} bytes
                </div>
            `);
        } else {
            // Create pulsing neon marker
            // Map markers can be simple Leaflet circle markers with glow
            const marker = L.circleMarker(coords, {
                color: '#ef4444', // Red for attack vectors
                fillColor: '#ef4444',
                fillOpacity: 0.6,
                radius: 8
            }).addTo(this.map);
            
            marker.bindPopup(`
                <div class="map-popup">
                    <strong>${country}</strong>
                    <br/>Traffic Originating from: ${pkt.source_ip}
                </div>
            `);
            
            this.mapMarkers[country] = marker;
        }
    }
    
    addAlertNotification(alert) {
        // Increment sidebar badge
        const badge = document.getElementById('sidebar-alerts-badge');
        const count = parseInt(badge.textContent) + 1;
        badge.textContent = count;
        badge.classList.add('badge-danger');
        
        this.showNotification(`ALERT TRIGGERED: ${alert.rule_name} from ${alert.source_ip}`, 'error');
        
        // If on alerts tab, prepend card dynamically
        if (this.activeTab === 'threat-alerts') {
            this.loadThreatAlerts();
        }
    }
    
    // --- DATABASE POLLING TELEMETRY ---
    
    async loadStatus() {
        try {
            const res = await fetch('/api/status', {
                headers: { 'Authorization': `Bearer ${this.token}` }
            });
            const data = await res.json();
            
            this.isCapturing = data.active;
            this.updateControlButtons();
            
            const textEl = document.getElementById('system-status-text');
            const dotEl = document.getElementById('sniffing-dot');
            
            if (this.isCapturing) {
                textEl.textContent = 'Sniffer Running';
                dotEl.classList.add('active');
            } else {
                textEl.textContent = 'Sniffer Offline';
                dotEl.classList.remove('active');
            }
            
            if (data.statistics && Object.keys(data.statistics).length > 0) {
                const stats = data.statistics;
                document.getElementById('stats-total-packets').textContent = stats.total_packets.toLocaleString();
                document.getElementById('stats-packet-rate').textContent = `${stats.packets_per_second || 0} /s`;
                
                // Track charts updating
                this.updateProtocolChart(stats.protocols);
                this.updateBandwidthChart(stats.total_packets);
                this.updateTalkersChart(stats.top_sources);
            }
            
            // Periodically load other metrics (Alert count and Unique flows count)
            if (this.token) {
                const alertRes = await fetch('/api/threats', {
                    headers: { 'Authorization': `Bearer ${this.token}` }
                });
                const alertData = await alertRes.json();
                if (alertData.alerts) {
                    document.getElementById('stats-threats').textContent = alertData.alerts.length.toString();
                    document.getElementById('sidebar-alerts-badge').textContent = alertData.alerts.length.toString();
                    if (alertData.alerts.length > 0) {
                        document.getElementById('sidebar-alerts-badge').classList.add('badge-danger');
                    }
                }
            }
        } catch (err) {
            console.error('Polling status error:', err);
        }
    }
    
    updateProtocolChart(protocols) {
        if (!protocols || !this.charts.protocol) return;
        
        const labels = ['TCP', 'UDP', 'DNS', 'ICMP', 'HTTP', 'HTTPS', 'Others'];
        const values = [
            protocols['TCP'] || 0,
            protocols['UDP'] || 0,
            protocols['DNS'] || 0,
            protocols['ICMP'] || 0,
            protocols['HTTP'] || 0,
            protocols['HTTPS'] || 0,
            protocols['Others'] || 0
        ];
        
        this.charts.protocol.data.datasets[0].data = values;
        this.charts.protocol.update();
    }
    
    updateBandwidthChart(totalPackets) {
        if (!this.charts.bandwidth) return;
        
        const nowStr = new Date().toLocaleTimeString();
        this.bandwidthLabels.push(nowStr);
        
        // Calculate diff rate
        let rate = 0;
        if (this.bandwidthData.length > 0) {
            const lastTotal = this.lastTotalPackets || 0;
            rate = totalPackets - lastTotal;
        }
        this.lastTotalPackets = totalPackets;
        this.bandwidthData.push(rate);
        
        if (this.bandwidthData.length > 10) {
            this.bandwidthData.shift();
            this.bandwidthLabels.shift();
        }
        
        this.charts.bandwidth.data.labels = this.bandwidthLabels;
        this.charts.bandwidth.data.datasets[0].data = this.bandwidthData;
        this.charts.bandwidth.update();
    }
    
    updateTalkersChart(sources) {
        if (!sources || !this.charts.talkers) return;
        
        const ips = Object.keys(sources).slice(0, 5);
        const counts = Object.values(sources).slice(0, 5);
        
        this.charts.talkers.data.labels = ips;
        this.charts.talkers.data.datasets[0].data = counts;
        this.charts.talkers.update();
    }
    
    // --- THREAT ALERTS RENDER ---
    
    async loadThreatAlerts() {
        try {
            const res = await fetch('/api/threats', {
                headers: { 'Authorization': `Bearer ${this.token}` }
            });
            const data = await res.json();
            
            const container = document.getElementById('alerts-timeline-container');
            container.innerHTML = '';
            
            let critical = 0, high = 0, medium = 0, low = 0;
            
            if (!data.alerts || data.alerts.length === 0) {
                container.innerHTML = `
                    <div class="no-data-msg text-center text-muted py-10">No threat alerts registered in database. Good security posture!</div>
                `;
            } else {
                data.alerts.forEach(a => {
                    const card = document.createElement('div');
                    const severity = a.severity.toLowerCase();
                    card.className = `alert-card ${severity}`;
                    
                    if (severity === 'critical') critical++;
                    if (severity === 'high') high++;
                    if (severity === 'medium') medium++;
                    if (severity === 'low') low++;
                    
                    const dt = new Date(a.timestamp).toLocaleString();
                    
                    card.innerHTML = `
                        <div class="alert-icon">⚠️</div>
                        <div class="alert-info-col">
                            <h4>${a.rule_name}</h4>
                            <p>${a.description}</p>
                            <span class="mitre-badge">MITRE ATT&CK: ${a.mitre_tactic} (${a.mitre_technique || 'N/A'})</span>
                        </div>
                        <div class="alert-meta-col">
                            <span class="time">${dt}</span>
                            <span>Source: <code>${a.source_ip}</code></span>
                        </div>
                    `;
                    container.appendChild(card);
                });
            }
            
            // Update counts
            document.getElementById('alert-cnt-critical').textContent = critical.toString();
            document.getElementById('alert-cnt-high').textContent = high.toString();
            document.getElementById('alert-cnt-medium').textContent = medium.toString();
            document.getElementById('alert-cnt-low').textContent = low.toString();
            
        } catch (err) {
            console.error('Error loading threat alerts:', err);
        }
    }
    
    // --- PCAP ANALYZER FILE DROP MODULE ---
    
    setupPcapDropZone() {
        const dropZone = document.getElementById('pcap-drop-zone');
        const fileInput = document.getElementById('pcap-file-input');
        const selectBtn = document.getElementById('pcap-select-btn');
        const resetBtn = document.getElementById('pcap-reset-btn');
        
        selectBtn.addEventListener('click', () => fileInput.click());
        
        fileInput.addEventListener('change', (e) => {
            if (e.target.files.length > 0) {
                this.uploadPcapFile(e.target.files[0]);
            }
        });
        
        dropZone.addEventListener('dragover', (e) => {
            e.preventDefault();
            dropZone.classList.add('dragover');
        });
        
        dropZone.addEventListener('dragleave', () => {
            dropZone.classList.remove('dragover');
        });
        
        dropZone.addEventListener('drop', (e) => {
            e.preventDefault();
            dropZone.classList.remove('dragover');
            if (e.dataTransfer.files.length > 0) {
                this.uploadPcapFile(e.dataTransfer.files[0]);
            }
        });
        
        resetBtn.addEventListener('click', () => {
            document.getElementById('pcap-results-panel').classList.add('hidden');
            dropZone.classList.remove('hidden');
            fileInput.value = '';
        });
    }
    
    async uploadPcapFile(file) {
        const formData = new FormData();
        formData.append('file', file);
        
        this.showLoading(true, 'Uploading & parsing PCAP file. Please wait, this runs Scapy filters...');
        
        try {
            const res = await fetch('/api/pcap/upload', {
                method: 'POST',
                headers: { 'Authorization': `Bearer ${this.token}` },
                body: formData
            });
            const data = await res.json();
            if (data.error) throw new Error(data.error);
            
            this.showNotification('PCAP analyzed successfully.', 'success');
            this.renderPcapResults(data.summary);
        } catch (err) {
            this.showNotification(err.message, 'error');
        } finally {
            this.showLoading(false);
        }
    }
    
    renderPcapResults(s) {
        document.getElementById('pcap-drop-zone').classList.add('hidden');
        document.getElementById('pcap-results-panel').classList.remove('hidden');
        
        document.getElementById('pcap-val-filename').textContent = s.filename;
        document.getElementById('pcap-val-packets').textContent = s.total_packets.toLocaleString();
        document.getElementById('pcap-val-bytes').textContent = s.total_bytes.toLocaleString() + ' B';
        document.getElementById('pcap-val-size').textContent = s.average_packet_size.toFixed(1) + ' B';
        document.getElementById('pcap-val-threats').textContent = s.threat_count;
        
        // Render protocols table
        const protoBody = document.getElementById('pcap-protocol-body');
        protoBody.innerHTML = '';
        Object.entries(s.protocols).forEach(([proto, details]) => {
            const tr = document.createElement('tr');
            tr.innerHTML = `
                <td><span class="protocol-badge protocol-${proto.toLowerCase()}">${proto}</span></td>
                <td>${details.count.toLocaleString()}</td>
                <td>${details.percentage}%</td>
            `;
            protoBody.appendChild(tr);
        });
        
        // Render top talkers
        const talkBody = document.getElementById('pcap-talkers-body');
        talkBody.innerHTML = '';
        Object.entries(s.top_sources).forEach(([ip, cnt]) => {
            const tr = document.createElement('tr');
            tr.innerHTML = `
                <td><code>${ip}</code></td>
                <td>${cnt.toLocaleString()}</td>
            `;
            talkBody.appendChild(tr);
        });
    }
    
    // --- THREAT HUNTING MODULE ---
    
    setupHuntingHandlers() {
        const input = document.getElementById('hunting-search-input');
        const submit = document.getElementById('hunting-submit-btn');
        
        submit.addEventListener('click', () => this.executeHunt(input.value));
        
        document.querySelectorAll('.preset-hunt-btn').forEach(btn => {
            btn.addEventListener('click', () => {
                const query = btn.dataset.query;
                input.value = query;
                this.executeHunt(query);
            });
        });
    }
    
    async executeHunt(query) {
        if (!query.trim()) return;
        
        this.showLoading(true, 'Searching threat repositories...');
        
        try {
            const res = await fetch(`/api/hunting/query?query=${encodeURIComponent(query)}`, {
                headers: { 'Authorization': `Bearer ${this.token}` }
            });
            const data = await res.json();
            
            // Render Alerts Discovered
            const alertBody = document.getElementById('hunt-alerts-body');
            alertBody.innerHTML = '';
            if (data.alerts.length === 0) {
                alertBody.innerHTML = '<tr><td colspan="4" class="text-center text-muted">No matching threat alerts found.</td></tr>';
            } else {
                data.alerts.forEach(a => {
                    const tr = document.createElement('tr');
                    tr.innerHTML = `
                        <td><strong>${a.rule_name}</strong></td>
                        <td><span class="text-${a.severity.toLowerCase()}">${a.severity}</span></td>
                        <td><code>${a.source_ip}</code></td>
                        <td>${a.mitre_tactic}</td>
                    `;
                    alertBody.appendChild(tr);
                });
            }
            
            // Render Correlated Packets
            const pktBody = document.getElementById('hunt-packets-body');
            pktBody.innerHTML = '';
            if (data.packets.length === 0) {
                pktBody.innerHTML = '<tr><td colspan="4" class="text-center text-muted">No correlated packets parsed.</td></tr>';
            } else {
                data.packets.forEach(p => {
                    const tr = document.createElement('tr');
                    tr.innerHTML = `
                        <td><code>${new Date(p.timestamp).toLocaleTimeString()}</code></td>
                        <td><code>${p.source_ip} -> ${p.dest_ip}</code></td>
                        <td><span class="protocol-badge protocol-${p.protocol.toLowerCase()}">${p.protocol}</span></td>
                        <td><code title="${p.info}">${p.info.substring(0, 40)}${p.info.length > 40 ? '...' : ''}</code></td>
                    `;
                    pktBody.appendChild(tr);
                });
            }
        } catch (err) {
            this.showNotification('Hunt failed: ' + err.message, 'error');
        } finally {
            this.showLoading(false);
        }
    }
    
    // --- ASSETS DISCOVERY MODULE ---
    
    async loadAssets() {
        try {
            const res = await fetch('/api/assets', {
                headers: { 'Authorization': `Bearer ${this.token}` }
            });
            const data = await res.json();
            
            const tbody = document.getElementById('assets-table-body');
            tbody.innerHTML = '';
            
            if (data.assets.length === 0) {
                tbody.innerHTML = '<tr><td colspan="6" class="text-center text-muted">No active network devices cataloged.</td></tr>';
            } else {
                data.assets.forEach(a => {
                    const ports = a.open_ports.length > 0 ? a.open_ports.join(', ') : 'None';
                    const tr = document.createElement('tr');
                    tr.innerHTML = `
                        <td><code>${a.ip_address}</code></td>
                        <td><code>${a.mac_address || 'N/A'}</code></td>
                        <td>${a.hostname || 'Unknown'}</td>
                        <td><span class="text-cyan">${ports}</span></td>
                        <td>${new Date(a.first_seen).toLocaleString()}</td>
                        <td>${new Date(a.last_seen).toLocaleString()}</td>
                    `;
                    tbody.appendChild(tr);
                });
            }
        } catch (err) {
            console.error('Failed to load assets inventory:', err);
        }
    }
    
    // --- REPORTS MANAGEMENT MODULE ---
    
    setupReportsHandlers() {
        document.getElementById('generate-report-btn').addEventListener('click', async () => {
            const format = document.getElementById('report-format-select').value;
            const days = document.getElementById('report-days-select').value;
            
            this.showLoading(true, 'Compiling network analytics...');
            
            try {
                const res = await fetch(`/api/reports/generate?format=${format}&days=${days}`, {
                    headers: { 'Authorization': `Bearer ${this.token}` }
                });
                
                if (!res.ok) throw new Error('Failed to generate report');
                
                const blob = await res.blob();
                const url = window.URL.createObjectURL(blob);
                const a = document.createElement('a');
                a.href = url;
                a.download = `packetforge_report_${Date.now()}.${format}`;
                document.body.appendChild(a);
                a.click();
                a.remove();
                window.URL.revokeObjectURL(url);
                
                this.showNotification('Report compiled and downloaded.', 'success');
                this.loadReports();
            } catch (err) {
                this.showNotification(err.message, 'error');
            } finally {
                this.showLoading(false);
            }
        });
    }
    
    async loadReports() {
        try {
            const res = await fetch('/api/reports', {
                headers: { 'Authorization': `Bearer ${this.token}` }
            });
            const data = await res.json();
            
            const tbody = document.getElementById('reports-archive-body');
            tbody.innerHTML = '';
            
            if (data.reports.length === 0) {
                tbody.innerHTML = '<tr><td colspan="4" class="text-center text-muted">No archived report compiles.</td></tr>';
            } else {
                data.reports.forEach(r => {
                    const tr = document.createElement('tr');
                    tr.innerHTML = `
                        <td>${new Date(r.timestamp).toLocaleString()}</td>
                        <td>${r.report_name}</td>
                        <td><code>${r.report_type}</code></td>
                        <td><a href="/api/reports/download/${r.id}?token=${this.token}" target="_blank" class="btn btn-secondary py-5 px-10">View File</a></td>
                    `;
                    tbody.appendChild(tr);
                });
            }
        } catch (err) {
            console.error('Error loading reports list:', err);
        }
    }
    
    // --- GLOBAL OVERLAY SPINNER ---
    
    showLoading(show, message = 'Processing...') {
        const overlay = document.getElementById('loading-overlay');
        document.getElementById('loading-overlay-text').textContent = message;
        if (show) {
            overlay.classList.add('show');
        } else {
            overlay.classList.remove('show');
        }
    }
    
    showNotification(message, type = 'success') {
        const notification = document.createElement('div');
        notification.className = `notification ${type}`;
        notification.textContent = message;
        
        Object.assign(notification.style, {
            position: 'fixed',
            top: '20px',
            right: '20px',
            padding: '12px 20px',
            borderRadius: '8px',
            color: 'white',
            fontFamily: 'Outfit, sans-serif',
            fontWeight: '600',
            fontSize: '0.9rem',
            zIndex: '999999',
            maxWidth: '400px',
            wordWrap: 'break-word',
            boxShadow: '0 8px 16px rgba(0,0,0,0.4)',
            background: type === 'error' ? '#ef4444' : '#10b981',
            transform: 'translateX(120%)',
            transition: 'transform 0.3s cubic-bezier(0.175, 0.885, 0.32, 1.275)'
        });
        
        document.body.appendChild(notification);
        setTimeout(() => notification.style.transform = 'translateX(0)', 10);
        
        setTimeout(() => {
            notification.style.transform = 'translateX(120%)';
            setTimeout(() => {
                if (notification.parentNode) notification.parentNode.removeChild(notification);
            }, 300);
        }, 4000);
    }
}

// Instantiate dashboard on page load
let appInstance;
document.addEventListener('DOMContentLoaded', () => {
    appInstance = new PacketForgeApp();
});