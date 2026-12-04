// P12-08: the CSP (script-src 'self') blocks inline event-handler attributes, so the
// page's static controls carry data-action / data-change-action and are wired here.
// Handlers resolve their target functions at event time, exactly as the old attributes did.
(function wireStaticHandlers() {
    const clickHandlers = {
        toggleSidebar: () => toggleSidebar(),
        handleLogout: () => handleLogout(),
    };
    document.querySelectorAll('[data-action]').forEach((el) => {
        const fn = clickHandlers[el.getAttribute('data-action')];
        if (fn) el.addEventListener('click', (e) => fn(el, e));
    });
    const changeHandlers = {
        loadDpoMetrics: () => loadDpoMetrics(),
    };
    document.querySelectorAll('[data-change-action]').forEach((el) => {
        const fn = changeHandlers[el.getAttribute('data-change-action')];
        if (fn) el.addEventListener('change', (e) => fn(el, e));
    });
})();

    const API_URL_DASHBOARD = '/api/v1/admin/admindash';
    const API_URL_DPR = '/api/v1/admin/grievance';
    const AUTH_TOKEN = localStorage.getItem('authToken');
    const FIDUCIARY_ID = localStorage.getItem('fiduciary_id');
    function esc(s) {
        if (s == null) return '';
        return String(s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;').replace(/'/g,'&#x27;');
    }

    // Operators are restricted from policy authoring and system settings.
    if (localStorage.getItem('role') === 'OPERATOR') {
        document.querySelectorAll('a[href="policies.html"], a[href="settings.html"], a[href="team.html"]').forEach(el => el.remove());
    }

    function toggleSidebar() {
        document.getElementById('sidebar').classList.toggle('open');
        document.getElementById('backdrop').classList.toggle('active');
    }

    /**
     * Initializes the Month Filter dropdown for current + 3 previous months.
     */
    function setupFilter() {
        const filter = document.getElementById('time-filter');
        const options = [];
        const now = new Date();

        for (let i = 0; i < 4; i++) {
            const d = new Date(now.getFullYear(), now.getMonth() - i, 1);
            const label = i === 0 ? "Current Month" : d.toLocaleString('default', { month: 'long', year: 'numeric' });

            // Format first and last day strings (YYYY-MM-DD)
            const firstDay = new Date(d.getFullYear(), d.getMonth(), 1).toISOString().split('T')[0];
            const lastDay = new Date(d.getFullYear(), d.getMonth() + 1, 0).toISOString().split('T')[0];

            options.push(`<option value="${firstDay}|${lastDay}">${label}</option>`);
        }
        filter.innerHTML = options.join('');
    }

    /**
     * Fetches and renders the simplified metrics based on the selected time period.
     */
    async function loadDpoMetrics() {
        const filterEl = document.getElementById('time-filter');
        if (!filterEl.value) return;

        const [start, end] = filterEl.value.split('|');

        try {
            const response = await fetch(API_URL_DASHBOARD, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json', 'Authorization': `Bearer ${AUTH_TOKEN}` },
                body: JSON.stringify({
                    "_func": "get_dpo_metrics",
                    "fiduciary_id": FIDUCIARY_ID,
                    "start_date": start,
                    "end_date": end
                })
            });

            const data = await response.json();

            if (data.status === 401) {
                alert("Session Expired: " + (data.message || "Authentication required."));
                handleLogout();
                return;
            }

            if (data.success && data.metrics) {
                const m = data.metrics;
                document.getElementById('metric-active-policies').textContent = m.active_policies || 0;
                document.getElementById('metric-consents').textContent = m.total_consents || 0;
            }
        } catch (error) {
            console.error("Metric load failure:", error);
            ['metric-active-policies', 'metric-consents'].forEach(id => { document.getElementById(id).textContent = 'Err'; });
        }
    }

    async function dprCall(payload) {
        const response = await fetch(API_URL_DPR, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', 'Authorization': `Bearer ${AUTH_TOKEN}` },
            body: JSON.stringify(Object.assign({ "fiduciary_id": FIDUCIARY_ID }, payload))
        });
        const data = await response.json();
        if (response.status === 401 || data.status === 401) {
            alert("Session Expired: " + (data.message || "Authentication required."));
            handleLogout();
            return null;
        }
        if (!response.ok) throw new Error(data.message || `status ${response.status}`);
        return data;
    }

    /**
     * The DPR Requests card: every request to date, and in red those not closed.
     * Cumulative, so it does not follow the period filter.
     */
    async function loadDprCounts() {
        const total = document.getElementById('metric-dpr-total');
        const open = document.getElementById('metric-dpr-open');
        try {
            const counts = await dprCall({ "_func": "get_dpr_request_counts" });
            if (!counts) return;
            total.textContent = counts.total || 0;
            open.textContent = `(${counts.open || 0} not closed)`;
        } catch (error) {
            console.error("DPR count load failure:", error);
            total.textContent = 'Err';
            open.textContent = '';
        }
    }

    const STATUS_STYLES = {
        NEW: 'bg-blue-100 text-blue-700',
        AWAITING_VERIFICATION: 'bg-amber-100 text-amber-700',
        IN_PROGRESS: 'bg-teal-100 text-teal-700',
        AWAITING_SYSTEM_OWNER: 'bg-purple-100 text-purple-700',
        FORWARDED_TO_PARTNER: 'bg-slate-200 text-slate-700',
    };

    function deadlineCell(row) {
        if (row.days_left == null) return '<td class="px-4 py-3 text-slate-400">No date</td>';
        const days = Number(row.days_left);
        const due = esc(new Date(row.due_date).toLocaleDateString());
        if (days < 0) return `<td class="px-4 py-3 font-semibold text-red-600">${Math.abs(days)} days OVERDUE <span class="font-normal text-slate-400">(${due})</span></td>`;
        return `<td class="px-4 py-3 font-semibold text-slate-600">${days} days left <span class="font-normal text-slate-400">(${due})</span></td>`;
    }

    /**
     * DPO Required Actions: every request that is not closed, in the order the server
     * gives them (by status, then by what is due first).
     */
    async function loadOpenRequests() {
        const tbody = document.getElementById('dpr-table-body');
        try {
            const rows = await dprCall({ "_func": "list_open_dpr_requests", "limit": 200 });
            if (!rows) return;
            if (!Array.isArray(rows) || rows.length === 0) {
                tbody.innerHTML = '<tr><td colspan="5" class="p-8 text-center text-slate-400 italic">No open requests.</td></tr>';
                return;
            }
            tbody.innerHTML = rows.map(r => `
                <tr class="hover:bg-slate-50 transition-colors">
                    <td class="px-4 py-3 font-mono text-xs"><a class="text-teal-700 font-bold hover:underline" href="grievances.html#${encodeURIComponent(r.request_ref)}">${esc(r.request_ref)}</a></td>
                    <td class="px-4 py-3 font-bold text-slate-700">${esc(r.right_name || String(r.right_code || '').replace(/_/g, ' '))}</td>
                    <td class="px-4 py-3 text-slate-500">${esc(new Date(r.submitted_at).toLocaleDateString())}</td>
                    ${deadlineCell(r)}
                    <td class="px-4 py-3">
                        <span class="px-2 py-0.5 rounded-full text-[10px] font-black uppercase ${STATUS_STYLES[r.status] || 'bg-slate-100 text-slate-600'}">${esc(String(r.status || '').replace(/_/g, ' '))}</span>
                    </td>
                </tr>
            `).join('');
        } catch (error) {
            console.error("Open request load failure:", error);
            tbody.innerHTML = '<tr><td colspan="5" class="p-8 text-center text-red-500">Could not load the open requests.</td></tr>';
        }
    }

    function handleLogout() {
        localStorage.clear();
        window.location.href = "../index.html";
    }

    window.onload = () => {
        setupFilter();
        loadDpoMetrics();
        loadDprCounts();
        loadOpenRequests();

        if (FIDUCIARY_ID) document.getElementById('fiduciary-id-display').textContent = FIDUCIARY_ID;

        const storedUser = localStorage.getItem('username');
        if (storedUser) document.getElementById('username').textContent = storedUser;
    };
