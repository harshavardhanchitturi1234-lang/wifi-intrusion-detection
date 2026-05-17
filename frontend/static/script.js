/* ══════════════════════════════════════════════════════════════
   WiFi Shield — Dashboard & Manage Page JavaScript
   Real-time AJAX updates, toast notifications, device actions
   ══════════════════════════════════════════════════════════════ */

// ── State ────────────────────────────────────────────────────
let previousData = null;
let refreshInterval = null;
const REFRESH_MS = 3000; // Poll every 3 seconds

// ── Init ─────────────────────────────────────────────────────
document.addEventListener("DOMContentLoaded", () => {
    fetchDevices();
    refreshInterval = setInterval(fetchDevices, REFRESH_MS);
});

// ── Fetch device data from API ───────────────────────────────
async function fetchDevices() {
    try {
        const res = await fetch("/api/devices");
        if (!res.ok) throw new Error("API error");
        const data = await res.json();

        // Detect new unauthorized devices for toast
        if (previousData) {
            detectNewUnauthorized(previousData, data);
        }

        updateDashboard(data);
        updateManagePage(data);
        previousData = data;
    } catch (err) {
        console.error("Fetch error:", err);
    }
}

// ── Trigger manual scan ──────────────────────────────────────
async function triggerScan() {
    const btn = document.getElementById("btn-scan");
    if (btn) {
        btn.classList.add("scanning");
    }

    showToast("info", "Scanning...", "Network scan in progress");

    try {
        await fetch("/api/scan", { method: "POST" });
        // Wait a moment then refresh
        setTimeout(async () => {
            await fetchDevices();
            if (btn) btn.classList.remove("scanning");
            showToast("success", "Scan Complete", "Device list updated");
        }, 4000);
    } catch (err) {
        console.error("Scan error:", err);
        if (btn) btn.classList.remove("scanning");
        showToast("danger", "Scan Failed", "Could not complete scan");
    }
}

// ── Device action (allow / block / unblock / remove) ─────────
async function deviceAction(mac, action) {
    const formData = new FormData();
    formData.append("mac", mac);
    formData.append("action", action);

    try {
        const res = await fetch("/action", {
            method: "POST",
            headers: { "X-Requested-With": "XMLHttpRequest" },
            body: formData
        });
        const result = await res.json();

        if (result.status === "ok") {
            const labels = {
                allow: "Device Authorized",
                block: "Device Blocked",
                remove_auth: "Authorization Removed",
                remove_block: "Device Unblocked"
            };
            const types = {
                allow: "success",
                block: "danger",
                remove_auth: "info",
                remove_block: "success"
            };
            showToast(types[action] || "info", labels[action] || "Action Done", `MAC: ${mac}`);

            // Refresh data after a short delay for rescan
            setTimeout(fetchDevices, 1500);
        }
    } catch (err) {
        console.error("Action error:", err);
        showToast("danger", "Action Failed", "Could not perform action");
    }
}

// ── Update Dashboard UI ──────────────────────────────────────
function updateDashboard(data) {
    // Stats
    animateNumber("stat-total", data.total || 0);
    animateNumber("stat-authorized", data.authorized ? data.authorized.length : 0);
    animateNumber("stat-unauthorized", data.unauthorized ? data.unauthorized.length : 0);
    animateNumber("stat-blocked", data.blocked ? data.blocked.length : 0);

    // Alert banner
    const banner = document.getElementById("alert-banner");
    const alertIcon = document.getElementById("alert-icon");
    const alertText = document.getElementById("alert-text");

    if (banner && alertIcon && alertText) {
        if (data.intrusion) {
            banner.className = "alert-banner danger";
            alertIcon.className = "fas fa-exclamation-triangle";
            alertText.textContent = `⚠ INTRUSION DETECTED — ${data.unauthorized.length} unauthorized device(s)`;
        } else {
            banner.className = "alert-banner secure";
            alertIcon.className = "fas fa-check-circle";
            alertText.textContent = "✓ Network Secure — No unauthorized devices detected";
        }
    }

    // Last scan time
    const lastScan = document.getElementById("last-scan");
    if (lastScan && data.last_scan) {
        lastScan.innerHTML = `<i class="fas fa-clock"></i><span>Last scan: ${data.last_scan}</span>`;
    }

    // Unauthorized badge on tab
    const badge = document.getElementById("unauth-badge");
    if (badge) {
        const count = data.unauthorized ? data.unauthorized.length : 0;
        if (count > 0) {
            badge.textContent = count;
            badge.classList.remove("hidden");
        } else {
            badge.classList.add("hidden");
        }
    }

    // Overview - Unauthorized devices list
    const overviewUnauth = document.getElementById("overview-unauthorized");
    const overviewUnauthCount = document.getElementById("overview-unauth-count");
    if (overviewUnauth) {
        if (data.unauthorized && data.unauthorized.length > 0) {
            overviewUnauthCount.textContent = data.unauthorized.length;
            overviewUnauth.innerHTML = data.unauthorized.map(d => `
                <div class="device-item">
                    <div class="device-info">
                        <span class="device-ip">${d.ip}</span>
                        <span class="device-mac">${d.mac}</span>
                    </div>
                    <div class="action-buttons">
                        <button class="btn-allow" onclick="deviceAction('${d.mac}', 'allow')">
                            <i class="fas fa-check"></i> Allow
                        </button>
                        <button class="btn-block" onclick="deviceAction('${d.mac}', 'block')">
                            <i class="fas fa-ban"></i> Block
                        </button>
                    </div>
                </div>
            `).join("");
        } else {
            overviewUnauthCount.textContent = "0";
            overviewUnauth.innerHTML = `
                <div class="empty-state">
                    <i class="fas fa-shield-halved"></i>
                    <p>No unauthorized devices detected</p>
                </div>
            `;
        }
    }

    // Overview - Authorized devices list
    const overviewAuth = document.getElementById("overview-authorized");
    const overviewAuthCount = document.getElementById("overview-auth-count");
    if (overviewAuth) {
        if (data.authorized && data.authorized.length > 0) {
            overviewAuthCount.textContent = data.authorized.length;
            overviewAuth.innerHTML = data.authorized.map(d => `
                <div class="device-item">
                    <div class="device-info">
                        <span class="device-ip">${d.ip}</span>
                        <span class="device-mac">${d.mac}</span>
                    </div>
                    <span class="status-badge authorized">
                        <i class="fas fa-check-circle"></i> Authorized
                    </span>
                </div>
            `).join("");
        } else {
            overviewAuthCount.textContent = "0";
            overviewAuth.innerHTML = `
                <div class="empty-state">
                    <i class="fas fa-plus-circle"></i>
                    <p>No authorized devices yet</p>
                </div>
            `;
        }
    }

    // All Devices table
    updateAllDevicesTable(data);

    // Unauthorized tab table
    updateUnauthTable(data);

    // Blocked tab table
    updateBlockedTable(data);
}

// ── All Devices Table ────────────────────────────────────────
function updateAllDevicesTable(data) {
    const tbody = document.getElementById("all-devices-body");
    const countBadge = document.getElementById("all-devices-count");
    if (!tbody) return;

    const all = [
        ...(data.authorized || []).map(d => ({ ...d, category: "authorized" })),
        ...(data.unauthorized || []).map(d => ({ ...d, category: "unauthorized" })),
        ...(data.blocked || []).map(d => ({ ...d, category: "blocked" }))
    ];

    if (countBadge) countBadge.textContent = all.length;

    if (all.length === 0) {
        tbody.innerHTML = `<tr><td colspan="4" class="empty-cell">No devices found</td></tr>`;
        return;
    }

    tbody.innerHTML = all.map(d => {
        const rowClass = d.category === "unauthorized" ? "row-danger" : d.category === "blocked" ? "row-blocked" : "row-safe";
        let statusBadge = "";
        let actions = "";

        if (d.category === "authorized") {
            statusBadge = `<span class="status-badge authorized"><i class="fas fa-check-circle"></i> Authorized</span>`;
            actions = `<button class="btn-remove" onclick="deviceAction('${d.mac}', 'remove_auth')"><i class="fas fa-times"></i> Remove</button>`;
        } else if (d.category === "unauthorized") {
            statusBadge = `<span class="status-badge unauthorized"><i class="fas fa-exclamation-triangle"></i> Unauthorized</span>`;
            actions = `
                <div class="action-buttons">
                    <button class="btn-allow" onclick="deviceAction('${d.mac}', 'allow')"><i class="fas fa-check"></i> Allow</button>
                    <button class="btn-block" onclick="deviceAction('${d.mac}', 'block')"><i class="fas fa-ban"></i> Block</button>
                </div>
            `;
        } else {
            statusBadge = `<span class="status-badge blocked"><i class="fas fa-ban"></i> Blocked</span>`;
            actions = `<button class="btn-unblock" onclick="deviceAction('${d.mac}', 'remove_block')"><i class="fas fa-unlock"></i> Unblock</button>`;
        }

        return `
            <tr class="${rowClass}">
                <td>${statusBadge}</td>
                <td class="col-ip">${d.ip}</td>
                <td class="col-mac">${d.mac}</td>
                <td>${actions}</td>
            </tr>
        `;
    }).join("");
}

// ── Unauthorized Table ───────────────────────────────────────
function updateUnauthTable(data) {
    const tbody = document.getElementById("unauth-devices-body");
    const countBadge = document.getElementById("unauth-devices-count");
    if (!tbody) return;

    const devices = data.unauthorized || [];
    if (countBadge) countBadge.textContent = devices.length;

    if (devices.length === 0) {
        tbody.innerHTML = `<tr><td colspan="4" class="empty-cell">No unauthorized devices — Network is secure</td></tr>`;
        return;
    }

    tbody.innerHTML = devices.map(d => `
        <tr class="row-danger">
            <td><span class="status-badge unauthorized"><i class="fas fa-exclamation-triangle"></i> Unauthorized</span></td>
            <td class="col-ip">${d.ip}</td>
            <td class="col-mac">${d.mac}</td>
            <td>
                <div class="action-buttons">
                    <button class="btn-allow" onclick="deviceAction('${d.mac}', 'allow')"><i class="fas fa-check"></i> Allow</button>
                    <button class="btn-block" onclick="deviceAction('${d.mac}', 'block')"><i class="fas fa-ban"></i> Block</button>
                </div>
            </td>
        </tr>
    `).join("");
}

// ── Blocked Table ────────────────────────────────────────────
function updateBlockedTable(data) {
    const tbody = document.getElementById("blocked-devices-body");
    const countBadge = document.getElementById("blocked-devices-count");
    if (!tbody) return;

    const devices = data.blocked || [];
    if (countBadge) countBadge.textContent = devices.length;

    if (devices.length === 0) {
        tbody.innerHTML = `<tr><td colspan="4" class="empty-cell">No blocked devices</td></tr>`;
        return;
    }

    tbody.innerHTML = devices.map(d => `
        <tr class="row-blocked">
            <td><span class="status-badge blocked"><i class="fas fa-ban"></i> Blocked</span></td>
            <td class="col-ip">${d.ip}</td>
            <td class="col-mac">${d.mac}</td>
            <td>
                <button class="btn-unblock" onclick="deviceAction('${d.mac}', 'remove_block')"><i class="fas fa-unlock"></i> Unblock</button>
            </td>
        </tr>
    `).join("");
}

// ── Update Manage Page ───────────────────────────────────────
function updateManagePage(data) {
    // Unauthorized
    const manageUnauthBody = document.getElementById("manage-unauth-body");
    const manageUnauthCount = document.getElementById("manage-unauth-count");
    if (manageUnauthBody) {
        const devices = data.unauthorized || [];
        if (manageUnauthCount) manageUnauthCount.textContent = devices.length;

        if (devices.length === 0) {
            manageUnauthBody.innerHTML = `<tr><td colspan="3" class="empty-cell">No unauthorized devices</td></tr>`;
        } else {
            manageUnauthBody.innerHTML = devices.map(d => `
                <tr class="row-danger">
                    <td class="col-ip">${d.ip}</td>
                    <td class="col-mac">${d.mac}</td>
                    <td>
                        <div class="action-buttons">
                            <button class="btn-allow" onclick="deviceAction('${d.mac}', 'allow')"><i class="fas fa-check"></i> Allow</button>
                            <button class="btn-block" onclick="deviceAction('${d.mac}', 'block')"><i class="fas fa-ban"></i> Block</button>
                        </div>
                    </td>
                </tr>
            `).join("");
        }
    }

    // Authorized
    const manageAuthBody = document.getElementById("manage-auth-body");
    const manageAuthCount = document.getElementById("manage-auth-count");
    if (manageAuthBody) {
        const devices = data.authorized || [];
        if (manageAuthCount) manageAuthCount.textContent = devices.length;

        if (devices.length === 0) {
            manageAuthBody.innerHTML = `<tr><td colspan="3" class="empty-cell">No authorized devices</td></tr>`;
        } else {
            manageAuthBody.innerHTML = devices.map(d => `
                <tr class="row-safe">
                    <td class="col-ip">${d.ip}</td>
                    <td class="col-mac">${d.mac}</td>
                    <td>
                        <div class="action-buttons">
                            <button class="btn-remove" onclick="deviceAction('${d.mac}', 'remove_auth')"><i class="fas fa-user-minus"></i> Remove</button>
                            <button class="btn-block" onclick="deviceAction('${d.mac}', 'block')"><i class="fas fa-ban"></i> Block</button>
                        </div>
                    </td>
                </tr>
            `).join("");
        }
    }

    // Blocked
    const manageBlockedBody = document.getElementById("manage-blocked-body");
    const manageBlockedCount = document.getElementById("manage-blocked-count");
    if (manageBlockedBody) {
        const devices = data.blocked || [];
        if (manageBlockedCount) manageBlockedCount.textContent = devices.length;

        if (devices.length === 0) {
            manageBlockedBody.innerHTML = `<tr><td colspan="3" class="empty-cell">No blocked devices</td></tr>`;
        } else {
            manageBlockedBody.innerHTML = devices.map(d => `
                <tr class="row-blocked">
                    <td class="col-ip">${d.ip}</td>
                    <td class="col-mac">${d.mac}</td>
                    <td>
                        <button class="btn-unblock" onclick="deviceAction('${d.mac}', 'remove_block')"><i class="fas fa-unlock"></i> Unblock</button>
                    </td>
                </tr>
            `).join("");
        }
    }
}

// ── Tab Switching ────────────────────────────────────────────
function switchTab(tabName) {
    // Remove active from all tabs and panels
    document.querySelectorAll(".nav-tab").forEach(t => t.classList.remove("active"));
    document.querySelectorAll(".tab-panel").forEach(p => p.classList.remove("active"));

    // Activate selected
    const tab = document.querySelector(`.nav-tab[data-tab="${tabName}"]`);
    const panel = document.getElementById(`panel-${tabName}`);

    if (tab) tab.classList.add("active");
    if (panel) panel.classList.add("active");
}

// ── Animated Number Updates ──────────────────────────────────
function animateNumber(elementId, newValue) {
    const el = document.getElementById(elementId);
    if (!el) return;

    const oldValue = parseInt(el.textContent) || 0;
    if (oldValue !== newValue) {
        el.textContent = newValue;
        el.classList.add("updated");
        setTimeout(() => el.classList.remove("updated"), 500);
    }
}

// ── Detect new unauthorized devices ──────────────────────────
function detectNewUnauthorized(oldData, newData) {
    const oldMacs = new Set((oldData.unauthorized || []).map(d => d.mac));
    const newUnauth = (newData.unauthorized || []).filter(d => !oldMacs.has(d.mac));

    newUnauth.forEach(d => {
        showToast("danger", "Intruder Detected!", `New device: ${d.ip} (${d.mac})`);
    });
}

// ── Toast Notifications ──────────────────────────────────────
function showToast(type, title, message) {
    const container = document.getElementById("toast-container");
    if (!container) return;

    const icons = {
        danger: "fas fa-exclamation-circle",
        success: "fas fa-check-circle",
        info: "fas fa-info-circle"
    };

    const toast = document.createElement("div");
    toast.className = `toast toast-${type}`;
    toast.innerHTML = `
        <i class="${icons[type] || icons.info} toast-icon"></i>
        <div class="toast-body">
            <div class="toast-title">${title}</div>
            <div class="toast-message">${message}</div>
        </div>
        <button class="toast-close" onclick="this.parentElement.remove()">
            <i class="fas fa-times"></i>
        </button>
    `;

    container.appendChild(toast);

    // Auto-remove after 4 seconds
    setTimeout(() => {
        if (toast.parentElement) {
            toast.remove();
        }
    }, 4000);
}
