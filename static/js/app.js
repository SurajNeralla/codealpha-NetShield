/* ==========================================================================
   NetShield IDS - Client-Side App Controller
   Vanilla JavaScript with Chart.js
   ========================================================================== */

// Global state variables
let activeIntervals = [];
let cachedAlerts = [];
let cachedRules = [];
let categoryChartInstance = null;
let trafficMiniChartInstance = null;
let activeAttackerIps = [];

// Network page chart instances
let chartPpsLive = null;
let chartEventsSeverity = null;
let chartProtocolsVolume = null;
let chartAppDistribution = null;

// Global settings caching
let currentSettings = {
    suricata_log_path: "",
    monitoring_enabled: false,
    demo_mode: true
};

/* ==========================================================================
   Monitoring & Control Controls
   ========================================================================== */

function fetchSystemSettings() {
    return fetch('/api/settings')
        .then(res => res.json())
        .then(data => {
            currentSettings = data;
            updateUIWithSettings();
            return data;
        })
        .catch(err => console.error("Error fetching system settings:", err));
}

function updateUIWithSettings() {
    const badge = document.getElementById('monitoring-badge');
    const badgeDot = document.getElementById('badge-dot');
    const badgeText = document.getElementById('badge-text');
    const btnStart = document.getElementById('btn-start-monitoring');
    const btnStop = document.getElementById('btn-stop-monitoring');
    
    // Engine mode tags
    const engineModeFooter = document.getElementById('footer-engine-mode');
    const engineStatusFooter = document.getElementById('footer-status-indicator');
    const reportEngine = document.getElementById('report-engine-mode');
    
    if (currentSettings.monitoring_enabled) {
        badge.className = "system-badge active";
        badgeDot.className = "dot green";
        badgeText.innerText = "● MONITORING ACTIVE";
        btnStart.style.display = "none";
        btnStop.style.display = "inline-flex";
    } else {
        badge.className = "system-badge inactive";
        badgeDot.className = "dot red";
        badgeText.innerText = "● SYSTEM INACTIVE";
        btnStart.style.display = "inline-flex";
        btnStop.style.display = "none";
    }
    
    const modeText = currentSettings.demo_mode ? "Demo Mode" : "Suricata Engine";
    if (engineModeFooter) engineModeFooter.innerText = modeText;
    if (reportEngine) reportEngine.innerText = modeText;
    
    const bannerDemo = document.getElementById('demo-banner');
    if (bannerDemo) {
        bannerDemo.style.display = (currentSettings.monitoring_enabled && currentSettings.demo_mode) ? "flex" : "none";
    }
    
    // Footer status
    if (engineStatusFooter) {
        if (currentSettings.monitoring_enabled) {
            engineStatusFooter.innerHTML = '<span class="dot green"></span> <span class="txt">Active</span>';
        } else {
            engineStatusFooter.innerHTML = '<span class="dot orange"></span> <span class="txt">Standby</span>';
        }
    }
}

function controlMonitoring(enable) {
    fetch('/api/monitoring/control', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ enabled: enable })
    })
    .then(res => res.json())
    .then(data => {
        if (data.status === 'success') {
            currentSettings.monitoring_enabled = enable;
            updateUIWithSettings();
            
            // Trigger quick refresh
            if (window.location.pathname === '/' || window.location.pathname === '/dashboard') {
                pollDashboardData();
            } else if (window.location.pathname === '/alerts') {
                loadAlertsData();
            }
        }
    })
    .catch(err => console.error("Error controlling monitoring:", err));
}

function triggerDemoRun() {
    // If monitoring is off, turn it on and run demo mode
    fetch('/api/monitoring/control', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ enabled: true, demo_mode: true })
    })
    .then(res => res.json())
    .then(data => {
        if (data.status === 'success') {
            currentSettings.monitoring_enabled = true;
            currentSettings.demo_mode = true;
            updateUIWithSettings();
            
            // Call simulated trigger endpoint
            fetch('/api/demo/trigger', { method: 'POST' })
                .then(res => res.json())
                .then(resData => {
                    // Refresh data
                    setTimeout(() => {
                        if (window.location.pathname === '/' || window.location.pathname === '/dashboard') {
                            pollDashboardData();
                        } else if (window.location.pathname === '/alerts') {
                            loadAlertsData();
                        }
                    }, 500);
                });
        }
    })
    .catch(err => console.error("Error triggering demo mode:", err));
}

/* ==========================================================================
   Dashboard View Operations
   ========================================================================== */

function initDashboardCharts() {
    // 1. Category Donut Chart
    const ctxCat = document.getElementById('category-chart');
    if (ctxCat) {
        categoryChartInstance = new Chart(ctxCat, {
            type: 'doughnut',
            data: {
                labels: ['Reconnaissance', 'Web Attacks', 'Authentication', 'Malware', 'DNS Anomalies', 'Policy Violations', 'Other'],
                datasets: [{
                    data: [0, 0, 0, 0, 0, 0, 0],
                    backgroundColor: [
                        '#f59e0b', // Recon - yellow/orange
                        '#ef4444', // Web - red
                        '#f97316', // Auth - orange
                        '#b91c1c', // Malware - dark red
                        '#3b82f6', // DNS - blue
                        '#10b981', // Policy - green
                        '#64748b'  // Other - slate
                    ],
                    borderWidth: 1,
                    borderColor: '#111827'
                }]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                plugins: {
                    legend: {
                        position: 'right',
                        labels: { color: '#f8fafc', font: { family: 'Outfit', size: 11 } }
                    }
                }
            }
        });
    }

    // 2. Traffic Mini Chart
    const ctxTraffic = document.getElementById('traffic-mini-chart');
    if (ctxTraffic) {
        trafficMiniChartInstance = new Chart(ctxTraffic, {
            type: 'line',
            data: {
                labels: ['', '', '', '', '', '', '', '', '', ''],
                datasets: [
                    {
                        label: 'TCP (kbps)',
                        data: [120, 185, 240, 160, 290, 310, 220, 350, 480, 520],
                        borderColor: '#3b82f6',
                        backgroundColor: 'rgba(59, 130, 246, 0.05)',
                        fill: true,
                        tension: 0.4,
                        borderWidth: 1.5,
                        pointRadius: 2
                    },
                    {
                        label: 'UDP (kbps)',
                        data: [40, 55, 30, 85, 90, 65, 80, 110, 130, 95],
                        borderColor: '#10b981',
                        backgroundColor: 'rgba(16, 185, 129, 0.05)',
                        fill: true,
                        tension: 0.4,
                        borderWidth: 1.5,
                        pointRadius: 2
                    }
                ]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                plugins: {
                    legend: {
                        position: 'top',
                        labels: { color: '#f8fafc', font: { family: 'Outfit', size: 10 } }
                    }
                },
                scales: {
                    x: { grid: { color: '#1f2937' }, ticks: { color: '#64748b' } },
                    y: { grid: { color: '#1f2937' }, ticks: { color: '#64748b' } }
                }
            }
        });
    }
}

function startGlobalPolling() {
    fetchSystemSettings();
    pollDashboardData();
    
    // Poll every 2 seconds
    const intervalId = setInterval(() => {
        pollDashboardData();
    }, 2000);
    
    activeIntervals.push(intervalId);
}

function pollDashboardData() {
    fetch('/api/alerts')
        .then(res => res.json())
        .then(data => {
            cachedAlerts = data.alerts;
            updateDashboardMetrics(data.stats);
            updateDashboardAlertFeed();
            updateDashboardCharts(data.alerts);
            updateDashboardThreatMap(data.alerts, data.blocklist);
            
            // Check check of Suricata status
            const suricataBanner = document.getElementById('suricata-missing-banner');
            if (suricataBanner) {
                suricataBanner.style.display = (!data.suricata_active && !currentSettings.demo_mode) ? "flex" : "none";
            }
        })
        .catch(err => console.error("Error polling alerts:", err));
}

function updateDashboardMetrics(stats) {
    if (!stats) return;
    
    const safeSetText = (id, val) => {
        const el = document.getElementById(id);
        if (el) el.innerText = typeof val === 'number' ? val.toLocaleString() : val;
    };
    
    safeSetText('stat-total', stats.total);
    safeSetText('stat-critical', stats.critical);
    safeSetText('stat-high', stats.high);
    safeSetText('stat-medium', stats.medium);
    safeSetText('stat-low', stats.low);
    safeSetText('stat-threats-detected', stats.total);
    safeSetText('stat-blocked', stats.blocked);
    
    // Threat trend label
    const trendLabel = document.getElementById('threat-trend-label');
    if (trendLabel) {
        if (stats.critical > 0) {
            trendLabel.className = "mini-trend red";
            trendLabel.innerHTML = '<i class="fa-solid fa-triangle-exclamation"></i> Critical';
        } else if (stats.high > 0) {
            trendLabel.className = "mini-trend orange";
            trendLabel.innerHTML = '<i class="fa-solid fa-circle-exclamation"></i> High';
        } else {
            trendLabel.className = "mini-trend green";
            trendLabel.innerHTML = '<i class="fa-solid fa-circle-check"></i> Clean';
        }
    }
    
    // Net status indicator
    const netStatus = document.getElementById('stat-status');
    if (netStatus) {
        if (stats.critical > 0 || stats.high > 3) {
            netStatus.className = "status-warn";
            netStatus.innerText = "Under Attack";
        } else {
            netStatus.className = "status-ok";
            netStatus.innerText = "Protected";
        }
    }
}

function updateDashboardAlertFeed() {
    const feed = document.getElementById('dashboard-alerts-feed');
    if (!feed) return;
    
    // Only take top 6 newest alerts
    const alertsToDisplay = cachedAlerts.slice(0, 6);
    
    if (alertsToDisplay.length === 0) {
        feed.innerHTML = `
            <div class="empty-state">
                <i class="fa-solid fa-shield-halved fa-3x"></i>
                <p>Sensor monitoring active. Awaiting network events...</p>
            </div>`;
        return;
    }
    
    // We will build html and replace
    let htmlContent = "";
    alertsToDisplay.forEach(alert => {
        // Format time
        let timeStr = alert.timestamp;
        if (timeStr.includes('T')) {
            timeStr = timeStr.split('T')[1].substring(0, 8);
        }
        
        const severityClass = alert.severity.toLowerCase();
        
        htmlContent += `
            <div class="alert-feed-item ${severityClass}" onclick="openAlertInvestigation(${alert.id})">
                <div class="alert-item-header">
                    <span class="alert-badge ${severityClass}">${alert.severity}</span>
                    <h4>${alert.signature}</h4>
                    <span class="time">${timeStr}</span>
                </div>
                <div class="alert-item-meta">
                    <span><strong>Src:</strong> ${alert.source_ip}</span>
                    <span><strong>Dst:</strong> ${alert.destination_ip}</span>
                    <span><strong>Proto:</strong> ${alert.protocol}</span>
                    <span><strong>Status:</strong> <span class="status-pill ${alert.status.toLowerCase().replace(' ', '-')}">${alert.status}</span></span>
                </div>
            </div>
        `;
    });
    
    feed.innerHTML = htmlContent;
}

function updateDashboardCharts(alerts) {
    if (!alerts) return;
    
    // 1. Update Category Chart
    const categories = {
        'Reconnaissance': 0, 'Web Attacks': 0, 'Authentication Attacks': 0, 
        'Malware Indicators': 0, 'DNS Anomalies': 0, 'Policy Violations': 0, 'Other': 0
    };
    
    alerts.forEach(a => {
        let cat = a.category;
        if (cat === 'Network Scanning') cat = 'Reconnaissance';
        if (categories[cat] !== undefined) {
            categories[cat]++;
        } else {
            categories['Other']++;
        }
    });
    
    if (categoryChartInstance) {
        categoryChartInstance.data.datasets[0].data = [
            categories['Reconnaissance'],
            categories['Web Attacks'],
            categories['Authentication Attacks'],
            categories['Malware Indicators'],
            categories['DNS Anomalies'],
            categories['Policy Violations'],
            categories['Other']
        ];
        categoryChartInstance.update();
    }
    
    // 2. Update Traffic Mini Chart with slight randomization for line movement (feels alive)
    if (trafficMiniChartInstance && currentSettings.monitoring_enabled) {
        // TCP
        const tcpData = trafficMiniChartInstance.data.datasets[0].data;
        tcpData.shift();
        let modifier = 0;
        if (alerts.length > 0) {
            modifier = alerts.filter(a => a.severity === 'Critical' || a.severity === 'High').length * 45;
        }
        tcpData.push(Math.max(100, Math.floor(Math.random() * 80) + 120 + modifier));
        
        // UDP
        const udpData = trafficMiniChartInstance.data.datasets[1].data;
        udpData.shift();
        udpData.push(Math.max(30, Math.floor(Math.random() * 40) + 50 + (alerts.filter(a => a.protocol === 'UDP').length * 20)));
        
        trafficMiniChartInstance.update();
    }
}

function updateDashboardThreatMap(alerts, blocklist) {
    const attackersContainer = document.getElementById('mini-map-attackers');
    if (!attackersContainer) return;
    
    // Get unique source IPs of the 4 most recent alerts
    const recentAlerts = alerts.slice(0, 4);
    const uniqueIps = [];
    const ipAlertMap = {};
    
    recentAlerts.forEach(a => {
        if (!uniqueIps.includes(a.source_ip)) {
            uniqueIps.push(a.source_ip);
            ipAlertMap[a.source_ip] = a;
        }
    });
    
    if (uniqueIps.length === 0) {
        attackersContainer.innerHTML = '';
        return;
    }
    
    // Position elements around the sensor node
    // Center node is located at roughly top: 65px (sensor) or bottom: 15px (protected)
    // Let's place attacker nodes in absolute positions
    const positions = [
        { top: '15px', left: '15px' },
        { top: '15px', right: '15px' },
        { top: '120px', left: '15px' },
        { top: '120px', right: '15px' }
    ];
    
    let htmlContent = "";
    uniqueIps.forEach((ip, idx) => {
        if (idx >= 4) return;
        const alert = ipAlertMap[ip];
        const isBlocked = blocklist.some(b => b.ip_address === ip);
        const severityClass = alert.severity.toLowerCase();
        const blockClass = isBlocked ? 'critical' : severityClass;
        const statusText = isBlocked ? 'BLOCKED' : alert.severity;
        
        const posStyle = positions[idx];
        const styleStr = Object.keys(posStyle).map(k => `${k}:${posStyle[k]}`).join(';');
        
        htmlContent += `
            <div class="mini-attacker-spoke ${blockClass}" style="${styleStr}" title="${ip} - ${alert.signature}">
                <i class="fa-solid ${isBlocked ? 'fa-ban text-red' : 'fa-triangle-exclamation'}"></i>
                <span class="mono">${ip}</span>
            </div>
        `;
    });
    
    attackersContainer.innerHTML = htmlContent;
}

/* ==========================================================================
   Alert Investigation Modal
   ========================================================================== */

function openAlertInvestigation(alertId) {
    fetch(`/api/alerts/${alertId}`)
        .then(res => res.json())
        .then(alert => {
            const modal = document.getElementById('investigation-modal');
            const container = document.getElementById('modal-alert-details');
            
            if (!alert || alert.error) {
                container.innerHTML = `<div class="error-msg">Alert not found in database.</div>`;
                modal.style.display = "block";
                return;
            }
            
            // Map severity to colored tag
            const sevClass = alert.severity.toLowerCase();
            
            container.innerHTML = `
                <div class="alert-detail-grid">
                    <div class="detail-item">
                        <label>Threat Signature</label>
                        <div class="val"><strong>${alert.signature}</strong></div>
                    </div>
                    <div class="detail-item">
                        <label>Detection Rule ID</label>
                        <div class="val mono">${alert.rule_id || 'SID-AUTO'}</div>
                    </div>
                    
                    <div class="detail-item">
                        <label>Severity Level</label>
                        <div class="val">
                            <span class="severity-tag ${sevClass}">${alert.severity}</span>
                        </div>
                    </div>
                    <div class="detail-item">
                        <label>Protocol & Time</label>
                        <div class="val"><span class="mono-badge green">${alert.protocol}</span> @ ${alert.timestamp}</div>
                    </div>
                    
                    <div class="detail-item">
                        <label>Source Host IP</label>
                        <div class="val mono text-red">${alert.source_ip}:${alert.source_port || ''}</div>
                    </div>
                    <div class="detail-item">
                        <label>Destination Host IP</label>
                        <div class="val mono">${alert.destination_ip}:${alert.destination_port || ''}</div>
                    </div>
                    
                    <div class="detail-item full-width">
                        <label>Category</label>
                        <div class="val">${alert.category}</div>
                    </div>
                    
                    <div class="detail-item full-width">
                        <label>Signature Description</label>
                        <div class="investigation-note">
                            <p>${alert.description}</p>
                        </div>
                    </div>

                    <div class="detail-item full-width">
                        <label>Recommended Mitigation Action</label>
                        <div class="val">
                            <i class="fa-solid fa-shield-halved text-green"></i> 
                            ${getRecommendedAction(alert.category, alert.source_ip)}
                        </div>
                    </div>
                </div>

                <div class="investigation-actions">
                    <h4>Mitigation Actions & Containment</h4>
                    <div class="actions-btn-group">
                        <button class="btn btn-danger" onclick="executeBlockAction(${alert.id}, '${alert.source_ip}', '${alert.signature}', '${alert.severity}')">
                            <i class="fa-solid fa-ban"></i> Block Source IP
                        </button>
                        <button class="btn btn-accent" onclick="changeAlertStatus(${alert.id}, 'Investigating')">
                            <i class="fa-solid fa-magnifying-glass"></i> Audit / Investigate
                        </button>
                        <button class="btn btn-success" onclick="changeAlertStatus(${alert.id}, 'Resolved')">
                            <i class="fa-solid fa-circle-check"></i> Resolve Alert
                        </button>
                        <button class="btn btn-outline" onclick="changeAlertStatus(${alert.id}, 'False Positive')">
                            <i class="fa-solid fa-eye-slash"></i> False Positive / Ignore
                        </button>
                    </div>
                </div>
            `;
            
            modal.style.display = "block";
        })
        .catch(err => console.error("Error opening alert investigation:", err));
}

function closeInvestigationModal() {
    document.getElementById('investigation-modal').style.display = "none";
}

function getRecommendedAction(category, srcIp) {
    switch (category) {
        case 'Web Attacks':
            return `Sanitize parameters, block source IP ${srcIp} immediately, and audit target database connection logs.`;
        case 'Reconnaissance':
        case 'Network Scanning':
            return `Mitigate scan activity. Filter outbound ping/echo requests, check host firewall logs, and restrict ${srcIp}.`;
        case 'Authentication Attacks':
            return `Enforce key-based credentials. Lock root logins, restrict ${srcIp} access, and update security baseline.`;
        case 'Malware Indicators':
            return `Isolate target node immediately. Perform local AV audit, investigate DNS queries, and quarantine infected workstation.`;
        case 'DNS Anomalies':
            return `Audit target DNS config. Quarantine exfiltration channel client, disable DNS outbound except to verified servers.`;
        default:
            return `Investigate raw payloads, isolate infected nodes, and review network architecture rules.`;
    }
}

function changeAlertStatus(alertId, newStatus) {
    fetch(`/api/alerts/${alertId}/status`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ status: newStatus })
    })
    .then(res => res.json())
    .then(data => {
        if (data.status === 'success') {
            closeInvestigationModal();
            // Trigger refresh
            if (window.location.pathname === '/' || window.location.pathname === '/dashboard') {
                pollDashboardData();
            } else if (window.location.pathname === '/alerts') {
                loadAlertsData();
            }
        }
    })
    .catch(err => console.error("Error changing status:", err));
}

function executeBlockAction(alertId, ipAddress, signature, severity) {
    fetch('/api/blocklist', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
            ip_address: ipAddress,
            reason: `Triggered alert: ${signature}`,
            severity: severity
        })
    })
    .then(res => res.json())
    .then(data => {
        if (data.status === 'success') {
            // After blocking, mark alert as Investigating
            changeAlertStatus(alertId, 'Investigating');
        } else {
            alert(data.message || "IP is already blocked.");
            closeInvestigationModal();
        }
    })
    .catch(err => console.error("Error blocking IP:", err));
}

/* ==========================================================================
   Live Alerts Page Operations
   ========================================================================== */

function startAlertPageOperations() {
    fetchSystemSettings();
    loadAlertsData();
    
    // Poll for alerts page updates
    const intervalId = setInterval(() => {
        loadAlertsData(false); // update list, don't flash spinner
    }, 2000);
    activeIntervals.push(intervalId);
}

function loadAlertsData(showSpinner = true) {
    const tableBody = document.getElementById('alerts-table-body');
    if (!tableBody) return;
    
    if (showSpinner && tableBody.innerHTML.includes('Loading alert records')) {
        tableBody.innerHTML = `
            <tr>
                <td colspan="8" class="text-center">
                    <i class="fa-solid fa-circle-notch fa-spin"></i> Fetching active logs...
                </td>
            </tr>`;
    }
    
    fetch('/api/alerts')
        .then(res => res.json())
        .then(data => {
            cachedAlerts = data.alerts;
            applyAlertFilters();
        })
        .catch(err => {
            console.error("Error loading alerts:", err);
            tableBody.innerHTML = `
                <tr>
                    <td colspan="8" class="text-center text-red">
                        <i class="fa-solid fa-circle-exclamation"></i> Failed to connect to local database server.
                    </td>
                </tr>`;
        });
}

function applyAlertFilters() {
    const tableBody = document.getElementById('alerts-table-body');
    if (!tableBody) return;
    
    const query = document.getElementById('search-input').value.toLowerCase().trim();
    const severity = document.getElementById('filter-severity').value;
    const protocol = document.getElementById('filter-protocol').value;
    const status = document.getElementById('filter-status').value;
    const category = document.getElementById('filter-category').value;
    
    let filtered = cachedAlerts;
    
    // Apply filters
    if (severity) filtered = filtered.filter(a => a.severity === severity);
    if (protocol) filtered = filtered.filter(a => a.protocol === protocol);
    if (status) filtered = filtered.filter(a => a.status === status);
    if (category) {
        filtered = filtered.filter(a => {
            let cat = a.category;
            if (category === 'Reconnaissance' && cat === 'Network Scanning') return true;
            return cat === category;
        });
    }
    
    // Apply search query
    if (query) {
        filtered = filtered.filter(a => 
            a.source_ip.toLowerCase().includes(query) ||
            a.destination_ip.toLowerCase().includes(query) ||
            a.signature.toLowerCase().includes(query) ||
            (a.rule_id && a.rule_id.toLowerCase().includes(query))
        );
    }
    
    // Update counter
    const countLabel = document.getElementById('filtered-alerts-count');
    if (countLabel) {
        countLabel.innerText = `Showing ${filtered.length} of ${cachedAlerts.length} alerts`;
    }
    
    if (filtered.length === 0) {
        tableBody.innerHTML = `
            <tr>
                <td colspan="8" class="text-center text-secondary">
                    <i class="fa-solid fa-magnifying-glass fa-2x"></i>
                    <p class="mt-10">No matching threat alerts found in history.</p>
                </td>
            </tr>`;
        return;
    }
    
    let rowsHtml = "";
    filtered.forEach(alert => {
        const sevClass = alert.severity.toLowerCase();
        
        rowsHtml += `
            <tr class="alert-row">
                <td class="mono font-sm">${alert.timestamp.replace('T', ' ')}</td>
                <td><span class="severity-tag ${sevClass}">${alert.severity}</span></td>
                <td><strong>${alert.signature}</strong><br><small class="text-muted mono font-xs">${alert.rule_id || 'SID-AUTO'}</small></td>
                <td class="mono">${alert.source_ip}:${alert.source_port || ''}</td>
                <td class="mono">${alert.destination_ip}:${alert.destination_port || ''}</td>
                <td><span class="mono-badge green">${alert.protocol}</span></td>
                <td><span class="status-pill ${alert.status.toLowerCase().replace(' ', '-')}">${alert.status}</span></td>
                <td>
                    <button class="btn btn-outline btn-xs" onclick="openAlertInvestigation(${alert.id})">
                        <i class="fa-solid fa-magnifying-glass"></i> Audit
                    </button>
                </td>
            </tr>
        `;
    });
    
    tableBody.innerHTML = rowsHtml;
}

function resetAlertFilters() {
    document.getElementById('search-input').value = "";
    document.getElementById('filter-severity').value = "";
    document.getElementById('filter-protocol').value = "";
    document.getElementById('filter-status').value = "";
    document.getElementById('filter-category').value = "";
    applyAlertFilters();
}

/* ==========================================================================
   Network Monitor Page Charts
   ========================================================================== */

function initNetworkMonitorCharts() {
    fetchSystemSettings();
    
    // 1. Packets per second Line Chart (Real-time baseline)
    const ctxPps = document.getElementById('chart-pps-live');
    if (ctxPps) {
        const labels = Array(30).fill('');
        const data = Array(30).fill(0).map(() => Math.floor(Math.random() * 150) + 700);
        
        chartPpsLive = new Chart(ctxPps, {
            type: 'line',
            data: {
                labels: labels,
                datasets: [{
                    label: 'Packets / Sec',
                    data: data,
                    borderColor: '#10b981',
                    backgroundColor: 'rgba(16, 185, 129, 0.05)',
                    borderWidth: 2,
                    tension: 0.3,
                    fill: true,
                    pointRadius: 0
                }]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                plugins: { legend: { display: false } },
                scales: {
                    x: { display: false },
                    y: { grid: { color: '#1f2937' }, ticks: { color: '#64748b' } }
                }
            }
        });
    }

    // 2. Severity Counts Bar Chart
    const ctxSev = document.getElementById('chart-events-severity');
    if (ctxSev) {
        chartEventsSeverity = new Chart(ctxSev, {
            type: 'bar',
            data: {
                labels: ['Low', 'Medium', 'High', 'Critical'],
                datasets: [{
                    label: 'Detections count',
                    data: [0, 0, 0, 0],
                    backgroundColor: ['#10b981', '#f59e0b', '#f97316', '#ef4444'],
                    borderRadius: 4
                }]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                plugins: { legend: { display: false } },
                scales: {
                    x: { grid: { display: false }, ticks: { color: '#64748b' } },
                    y: { grid: { color: '#1f2937' }, ticks: { color: '#64748b', stepSize: 1 } }
                }
            }
        });
    }

    // 3. Protocol Traffic Volume Line Chart
    const ctxVol = document.getElementById('chart-protocols-volume');
    if (ctxVol) {
        const labels = Array(15).fill('');
        chartProtocolsVolume = new Chart(ctxVol, {
            type: 'line',
            data: {
                labels: labels,
                datasets: [
                    {
                        label: 'TCP Traffic (kbps)',
                        data: Array(15).fill(0).map(() => Math.floor(Math.random() * 100) + 300),
                        borderColor: '#3b82f6',
                        borderWidth: 1.5,
                        tension: 0.4,
                        pointRadius: 1.5
                    },
                    {
                        label: 'UDP Traffic (kbps)',
                        data: Array(15).fill(0).map(() => Math.floor(Math.random() * 40) + 80),
                        borderColor: '#10b981',
                        borderWidth: 1.5,
                        tension: 0.4,
                        pointRadius: 1.5
                    },
                    {
                        label: 'HTTP Traffic (kbps)',
                        data: Array(15).fill(0).map(() => Math.floor(Math.random() * 120) + 150),
                        borderColor: '#f59e0b',
                        borderWidth: 1.5,
                        tension: 0.4,
                        pointRadius: 1.5
                    },
                    {
                        label: 'DNS Traffic (kbps)',
                        data: Array(15).fill(0).map(() => Math.floor(Math.random() * 20) + 40),
                        borderColor: '#b91c1c',
                        borderWidth: 1.5,
                        tension: 0.4,
                        pointRadius: 1.5
                    }
                ]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                plugins: {
                    legend: { labels: { color: '#f8fafc', font: { family: 'Outfit', size: 10 } } }
                },
                scales: {
                    x: { display: false },
                    y: { grid: { color: '#1f2937' }, ticks: { color: '#64748b' } }
                }
            }
        });
    }

    // 4. App Distribution Pie Chart
    const ctxApp = document.getElementById('chart-app-distribution');
    if (ctxApp) {
        chartAppDistribution = new Chart(ctxApp, {
            type: 'pie',
            data: {
                labels: ['TCP-HTTP', 'UDP-DNS', 'TLS/SSL', 'SSH/SFTP', 'Other'],
                datasets: [{
                    data: [35, 15, 40, 8, 2],
                    backgroundColor: ['#f59e0b', '#3b82f6', '#10b981', '#f97316', '#64748b'],
                    borderWidth: 1,
                    borderColor: '#111827'
                }]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                plugins: {
                    legend: {
                        position: 'right',
                        labels: { color: '#f8fafc', font: { family: 'Outfit', size: 10 } }
                    }
                }
            }
        });
    }
}

function startNetworkPolling() {
    pollNetworkPageData();
    const intervalId = setInterval(() => {
        pollNetworkPageData();
    }, 2000);
    activeIntervals.push(intervalId);
}

function pollNetworkPageData() {
    fetch('/api/alerts')
        .then(res => res.json())
        .then(data => {
            const stats = data.stats;
            const alerts = data.alerts;
            
            // 1. Update Severity Chart
            if (chartEventsSeverity) {
                chartEventsSeverity.data.datasets[0].data = [
                    stats.low, stats.medium, stats.high, stats.critical
                ];
                chartEventsSeverity.update();
            }
            
            // 2. Push live updates to packets line (simulate waveforms)
            if (chartPpsLive && currentSettings.monitoring_enabled) {
                const ppsData = chartPpsLive.data.datasets[0].data;
                ppsData.shift();
                
                // Add spike if there are alerts
                const spike = alerts.filter(a => a.severity === 'Critical').length * 150;
                const newPps = Math.floor(Math.random() * 120) + 750 + spike;
                ppsData.push(newPps);
                
                chartPpsLive.update();
                
                const ppsLabel = document.getElementById('net-pps');
                if (ppsLabel) ppsLabel.innerText = `${newPps} pps`;
                
                // Random bandwidth change
                const bandwidthLabel = document.getElementById('net-bandwidth');
                if (bandwidthLabel) {
                    const mbps = ((newPps * 1200 * 8) / 1000000).toFixed(1);
                    bandwidthLabel.innerText = `${mbps} Mbps`;
                }
            }
            
            // 3. Protocols Volume charts update
            if (chartProtocolsVolume && currentSettings.monitoring_enabled) {
                chartProtocolsVolume.data.datasets.forEach((dataset, idx) => {
                    const dataPoints = dataset.data;
                    dataPoints.shift();
                    
                    let baseRand = 50;
                    if (idx === 0) baseRand = Math.random() * 100 + 300; // TCP
                    else if (idx === 1) baseRand = Math.random() * 30 + 60;   // UDP
                    else if (idx === 2) baseRand = Math.random() * 80 + 120;  // HTTP
                    else baseRand = Math.random() * 15 + 30; // DNS
                    
                    dataPoints.push(Math.floor(baseRand));
                });
                chartProtocolsVolume.update();
            }
            
            // Update connections counter
            const connLabel = document.getElementById('net-connections');
            if (connLabel && currentSettings.monitoring_enabled) {
                connLabel.innerText = Math.floor(Math.random() * 20) + 115;
            }
        })
        .catch(err => console.error("Error polling network data:", err));
}

/* ==========================================================================
   IDS Detection Rules Operations
   ========================================================================== */

function loadRulesData() {
    const tableBody = document.getElementById('rules-table-body');
    if (!tableBody) return;
    
    fetch('/api/rules')
        .then(res => res.json())
        .then(rules => {
            cachedRules = rules;
            renderRulesTable(rules);
        })
        .catch(err => {
            console.error("Error loading rules:", err);
            tableBody.innerHTML = `<tr><td colspan="8" class="text-center text-red">Failed to read database rules.</td></tr>`;
        });
}

function renderRulesTable(rules) {
    const tableBody = document.getElementById('rules-table-body');
    if (!tableBody) return;
    
    if (rules.length === 0) {
        tableBody.innerHTML = `<tr><td colspan="8" class="text-center">No rules defined in rule base.</td></tr>`;
        return;
    }
    
    let rowsHtml = "";
    rules.forEach(rule => {
        const sevClass = rule.severity.toLowerCase();
        
        rowsHtml += `
            <tr class="rule-row">
                <td class="mono font-sm font-bold">${rule.rule_id}</td>
                <td><strong>${rule.name}</strong><br><small class="text-muted">${rule.condition}</small></td>
                <td>${rule.category}</td>
                <td><span class="severity-tag ${sevClass}">${rule.severity}</span></td>
                <td><span class="mono-badge green">${rule.protocol}</span></td>
                <td>
                    <span class="mono font-sm ${rule.enabled ? 'text-green' : 'text-red'}">
                        ● ${rule.enabled ? 'Enabled' : 'Disabled'}
                    </span>
                </td>
                <td>${rule.action}</td>
                <td>
                    <button class="btn btn-outline btn-xs" onclick="toggleRule('${rule.rule_id}', ${!rule.enabled})">
                        <i class="fa-solid ${rule.enabled ? 'fa-toggle-on text-green' : 'fa-toggle-off'}"></i> 
                        ${rule.enabled ? 'Disable' : 'Enable'}
                    </button>
                </td>
            </tr>
        `;
    });
    
    tableBody.innerHTML = rowsHtml;
}

function filterRulesTable() {
    const query = document.getElementById('rule-search').value.toLowerCase().trim();
    const severity = document.getElementById('rule-filter-severity').value;
    const category = document.getElementById('rule-filter-category').value;
    
    let filtered = cachedRules;
    
    if (severity) filtered = filtered.filter(r => r.severity === severity);
    if (category) filtered = filtered.filter(r => r.category === category);
    
    if (query) {
        filtered = filtered.filter(r => 
            r.name.toLowerCase().includes(query) ||
            r.rule_id.toLowerCase().includes(query) ||
            r.condition.toLowerCase().includes(query)
        );
    }
    
    renderRulesTable(filtered);
}

function submitCustomRule(event) {
    event.preventDefault();
    
    const name = document.getElementById('rule-name').value;
    const category = document.getElementById('rule-category').value;
    const severity = document.getElementById('rule-severity').value;
    const protocol = document.getElementById('rule-protocol').value;
    const condition = document.getElementById('rule-condition').value;
    
    fetch('/api/rules', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ name, category, severity, protocol, condition })
    })
    .then(res => res.json())
    .then(data => {
        if (data.status === 'success') {
            alert(`Detection rule ${data.rule.rule_id} created successfully.`);
            resetRuleForm();
            loadRulesData(); // Reload table
        } else {
            alert(data.message || "Failed to create rule.");
        }
    })
    .catch(err => console.error("Error creating rule:", err));
}

function toggleRule(ruleId, enable) {
    fetch(`/api/rules/${ruleId}/toggle`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ enabled: enable })
    })
    .then(res => res.json())
    .then(data => {
        if (data.status === 'success') {
            loadRulesData();
        }
    })
    .catch(err => console.error("Error toggling rule:", err));
}

function resetRuleForm() {
    document.getElementById('create-rule-form').reset();
}

/* ==========================================================================
   Blocklist Operations
   ========================================================================== */

function loadBlocklistData() {
    const tableBody = document.getElementById('blocklist-table-body');
    if (!tableBody) return;
    
    fetch('/api/blocklist')
        .then(res => res.json())
        .then(blocklist => {
            // Update counter
            const counter = document.getElementById('blocklist-count');
            if (counter) counter.innerText = `${blocklist.length} Hosts Blocked`;
            
            renderBlocklistTable(blocklist);
        })
        .catch(err => {
            console.error("Error loading blocklist:", err);
            tableBody.innerHTML = `<tr><td colspan="6" class="text-center text-red">Failed to read blocklist.</td></tr>`;
        });
}

function renderBlocklistTable(list) {
    const tableBody = document.getElementById('blocklist-table-body');
    if (!tableBody) return;
    
    if (list.length === 0) {
        tableBody.innerHTML = `
            <tr>
                <td colspan="6" class="text-center text-secondary">
                    <i class="fa-solid fa-user-check fa-2x"></i>
                    <p class="mt-10">No hosts are currently blocked. Security parameters nominal.</p>
                </td>
            </tr>`;
        return;
    }
    
    let rowsHtml = "";
    list.forEach(b => {
        rowsHtml += `
            <tr class="block-row">
                <td class="mono font-bold text-red">${b.ip_address}</td>
                <td>${b.reason}</td>
                <td><span class="severity-tag ${b.severity.toLowerCase()}">${b.severity}</span></td>
                <td class="mono">${b.created_at}</td>
                <td>
                    <span class="status-pill investigating">
                        <i class="fa-solid fa-ban"></i> Blocked
                    </span>
                </td>
                <td>
                    <button class="btn btn-outline btn-xs" onclick="removeIPBlock('${b.ip_address}')">
                        <i class="fa-solid fa-unlock"></i> Unblock IP
                    </button>
                </td>
            </tr>
        `;
    });
    
    tableBody.innerHTML = rowsHtml;
}

function removeIPBlock(ipAddress) {
    fetch(`/api/blocklist/remove`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ ip_address: ipAddress })
    })
    .then(res => res.json())
    .then(data => {
        if (data.status === 'success') {
            loadBlocklistData();
        }
    })
    .catch(err => console.error("Error unblocking IP:", err));
}

function filterBlocklistTable() {
    const query = document.getElementById('blocklist-search').value.toLowerCase().trim();
    
    fetch('/api/blocklist')
        .then(res => res.json())
        .then(blocklist => {
            let filtered = blocklist;
            if (query) {
                filtered = blocklist.filter(b => 
                    b.ip_address.toLowerCase().includes(query) ||
                    b.reason.toLowerCase().includes(query)
                );
            }
            renderBlocklistTable(filtered);
        });
}

/* ==========================================================================
   Threat Map Panel
   ========================================================================== */

function initFullThreatMap() {
    fetchSystemSettings();
    pollThreatMapData();
    
    const intervalId = setInterval(() => {
        pollThreatMapData();
    }, 2000);
    activeIntervals.push(intervalId);
}

function pollThreatMapData() {
    fetch('/api/alerts')
        .then(res => res.json())
        .then(data => {
            renderFullThreatMapNodes(data.alerts, data.blocklist);
        })
        .catch(err => console.error("Error polling map data:", err));
}

function renderFullThreatMapNodes(alerts, blocklist) {
    const container = document.getElementById('interactive-spokes-container');
    if (!container) return;
    
    // Get unique source hosts of recent alerts (limit to 6 for clean visual overlay)
    const uniqueIps = [];
    const ipAlertMap = {};
    
    alerts.forEach(a => {
        if (!uniqueIps.includes(a.source_ip)) {
            uniqueIps.push(a.source_ip);
            ipAlertMap[a.source_ip] = a;
        }
    });
    
    // Clear dynamic spokes
    container.innerHTML = "";
    
    if (uniqueIps.length === 0) {
        return;
    }
    
    // We will place nodes in polar coordinates around the center gateway node
    // Canvas container coordinates
    const rect = container.getBoundingClientRect();
    const width = rect.width || 750;
    const height = rect.height || 450;
    
    const centerX = width / 2;
    const centerY = height / 2;
    const radius = Math.min(width, height) * 0.35; // circular distance
    
    let htmlContent = "";
    let svgOverlay = `<svg class="threat-map-svg-overlay" width="${width}" height="${height}">`;
    
    uniqueIps.slice(0, 6).forEach((ip, idx) => {
        const alert = ipAlertMap[ip];
        const isBlocked = blocklist.some(b => b.ip_address === ip);
        const severityClass = alert.severity.toLowerCase();
        
        // Calculate coordinate position
        // Space out up to 6 nodes evenly on circle
        const angle = (idx * 2 * Math.PI) / Math.min(uniqueIps.length, 6) - (Math.PI / 2);
        
        const nodeX = centerX + radius * Math.cos(angle);
        const nodeY = centerY + radius * Math.sin(angle);
        
        // Offset coordinate positions to center of the absolute positioned div (140px width, 60px height)
        const leftStyle = nodeX - 70;
        const topStyle = nodeY - 30;
        
        const blockClass = isBlocked ? 'blocked' : severityClass;
        
        // Add absolute positioned host box HTML
        htmlContent += `
            <div class="attacker-node-element ${blockClass}" style="left:${leftStyle}px; top:${topStyle}px;" onclick="openAlertInvestigation(${alert.id})">
                <span class="ip mono">${ip}</span>
                <span class="sig" title="${alert.signature}">${alert.signature}</span>
                <span class="severity-tag ${severityClass} btn-xs">${isBlocked ? 'BLOCKED' : alert.severity}</span>
            </div>
        `;
        
        // Draw SVG dashed lines pointing into the Center Gateway (located at centerX, centerY + 30px roughly)
        // Center of the Gateway Node is centerX, centerY + 45px
        const targetX = centerX;
        const targetY = centerY + 45;
        
        let strokeColor = "#3b82f6"; // Low severity color default
        if (severityClass === 'critical') strokeColor = "#ef4444";
        else if (severityClass === 'high') strokeColor = "#f97316";
        else if (severityClass === 'medium') strokeColor = "#f59e0b";
        
        if (isBlocked) strokeColor = "#64748b"; // gray/blocked
        
        svgOverlay += `
            <line class="svg-vector-line" x1="${nodeX}" y1="${nodeY}" x2="${targetX}" y2="${targetY}" 
                  stroke="${strokeColor}" stroke-width="${isBlocked ? '1' : '2'}" />
        `;
    });
    
    svgOverlay += `</svg>`;
    
    // Inject
    container.innerHTML = svgOverlay + htmlContent;
}

/* ==========================================================================
   Reports Page Assessment Preview
   ========================================================================== */

function loadReportPreview() {
    fetchSystemSettings();
    const container = document.getElementById('report-preview-container');
    if (!container) return;
    
    fetch('/api/reports/preview')
        .then(res => res.json())
        .then(data => {
            if (!data || data.error) {
                container.innerHTML = `<div class="text-center p-40">Failed to render report summary.</div>`;
                return;
            }
            
            // Format recommendations
            let recsHtml = "";
            data.recommendations.forEach(r => {
                recsHtml += `<li>${r}</li>`;
            });
            
            // Format table timeline
            let timelineHtml = "";
            data.timeline.slice(0, 5).forEach(alert => {
                let timeStr = alert.timestamp;
                if (timeStr.includes('T')) {
                    timeStr = timeStr.replace('T', ' ');
                }
                timelineHtml += `
                    <tr>
                        <td class="mono">${timeStr}</td>
                        <td><strong>${alert.signature}</strong></td>
                        <td><span class="severity-tag ${alert.severity.toLowerCase()}">${alert.severity}</span></td>
                        <td class="mono">${alert.source_ip}</td>
                        <td class="mono">${alert.protocol}</td>
                    </tr>
                `;
            });
            if (data.timeline.length === 0) {
                timelineHtml = `<tr><td colspan="5" class="text-center">No alerts logged during this window.</td></tr>`;
            }
            
            container.innerHTML = `
                <div class="preview-hdr">
                    <h2>${data.title}</h2>
                    <div class="preview-meta">
                        <span><strong>Assessment Period:</strong> ${data.monitoring_period}</span><br>
                        <span><strong>Report Export Time:</strong> ${data.generated_at}</span>
                    </div>
                </div>

                <div class="preview-section">
                    <h3>Executive Summary</h3>
                    <p>${data.summary}</p>
                    
                    <div class="preview-grid-stats">
                        <div class="preview-stat-item critical">
                            <span class="val">${data.critical_alerts}</span><br>
                            <span class="lbl">Critical</span>
                        </div>
                        <div class="preview-stat-item high">
                            <span class="val">${data.high_alerts}</span><br>
                            <span class="lbl">High</span>
                        </div>
                        <div class="preview-stat-item medium">
                            <span class="val">${data.medium_alerts}</span><br>
                            <span class="lbl">Medium</span>
                        </div>
                        <div class="preview-stat-item low">
                            <span class="val">${data.low_alerts}</span><br>
                            <span class="lbl">Low</span>
                        </div>
                    </div>
                </div>

                <div class="preview-section">
                    <h3>Recent Detections Timeline</h3>
                    <table class="preview-table">
                        <thead>
                            <tr>
                                <th>Timestamp</th>
                                <th>Signature</th>
                                <th>Severity</th>
                                <th>Source IP</th>
                                <th>Proto</th>
                            </tr>
                        </thead>
                        <tbody>
                            ${timelineHtml}
                        </tbody>
                    </table>
                </div>

                <div class="preview-section">
                    <h3>Incident Response Actions</h3>
                    <p>NetShield containment logging successfully restricted <strong>${data.blocked_sources}</strong> attacking IP nodes in the firewall simulation table.</p>
                </div>

                <div class="preview-section">
                    <h3>Security Mitigation Actions</h3>
                    <ol class="preview-recs">
                        ${recsHtml}
                    </ol>
                </div>
            `;
        })
        .catch(err => {
            console.error("Error loading report preview:", err);
            container.innerHTML = `<div class="text-center p-40 text-red">Error compiling preview.</div>`;
        });
}

/* ==========================================================================
   System Health Diagnostics
   ========================================================================== */

function refreshHealthMetrics() {
    fetchSystemSettings();
    
    // Components targets
    const suricataIcon = document.getElementById('health-suricata-icon');
    const suricataBadge = document.getElementById('health-suricata-badge');
    const suricataDesc = document.getElementById('health-suricata-desc');
    
    const diagOs = document.getElementById('diag-os');
    const diagPython = document.getElementById('diag-python');
    const diagDbPath = document.getElementById('diag-db-path');
    const diagTotal = document.getElementById('diag-total-alerts');
    const diagRules = document.getElementById('diag-active-rules');
    const diagDemo = document.getElementById('diag-demo-status');
    
    fetch('/api/health')
        .then(res => res.json())
        .then(data => {
            // Update Suricata Status
            if (data.suricata_installed) {
                suricataIcon.className = "icon-indicator green";
                suricataBadge.className = "health-badge green";
                suricataBadge.innerText = "Running";
                suricataDesc.innerText = "IDS Core engine active";
            } else {
                suricataIcon.className = "icon-indicator red";
                suricataBadge.className = "health-badge red";
                suricataBadge.innerText = "Not Installed";
                suricataDesc.innerText = "Log file missing, running in demo mode";
            }
            
            // Diagnostics table
            if (diagOs) diagOs.innerText = data.os;
            if (diagPython) diagPython.innerText = data.python_version;
            if (diagDbPath) diagDbPath.innerText = data.database_path;
            if (diagTotal) diagTotal.innerText = data.total_alerts;
            if (diagRules) diagRules.innerText = data.total_rules;
            if (diagDemo) {
                diagDemo.innerText = currentSettings.demo_mode ? "ACTIVE" : "DISABLED";
                diagDemo.className = currentSettings.demo_mode ? "text-green mono font-bold" : "text-muted mono";
            }
        })
        .catch(err => console.error("Error refreshing health:", err));
}

/* ==========================================================================
   Settings Management
   ========================================================================== */

function loadSettingsData() {
    fetchSystemSettings().then(data => {
        const pathInput = document.getElementById('settings-log-path');
        const demoCheckbox = document.getElementById('settings-demo-mode');
        
        if (pathInput) pathInput.value = data.suricata_log_path;
        if (demoCheckbox) demoCheckbox.checked = data.demo_mode;
    });
}

function saveSystemSettings(event) {
    event.preventDefault();
    
    const path = document.getElementById('settings-log-path').value;
    const demo = document.getElementById('settings-demo-mode').checked;
    
    fetch('/api/settings', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
            suricata_log_path: path,
            demo_mode: demo
        })
    })
    .then(res => res.json())
    .then(data => {
        if (data.status === 'success') {
            alert("Settings updated successfully.");
            currentSettings.suricata_log_path = path;
            currentSettings.demo_mode = demo;
            updateUIWithSettings();
        } else {
            alert(data.message || "Failed to update settings.");
        }
    })
    .catch(err => console.error("Error saving settings:", err));
}

// Window event listener cleanup for intervals on view redirection
window.addEventListener('beforeunload', () => {
    activeIntervals.forEach(id => clearInterval(id));
});
