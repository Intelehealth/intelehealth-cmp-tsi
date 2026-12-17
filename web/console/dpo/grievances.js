// DPR Requests: the pending requests (every dpr_request row that is not closed), and
// for each request a view, its outcome, and a status change.
//
// The CSP (script-src 'self') blocks inline event handlers, so every control is wired
// here. The list is read from dpr_request (list_open_dpr_requests); a status change
// (update_dpr_request_status) sets the request's status and the matching status of the
// row it was filed as together. The view of a request that is not closed asks for its
// outcome and the reason for it; saving them closes the request (the same call, with
// the status CLOSED).
(function () {
    'use strict';

    const API_URL_DPR = '/api/v1/admin/grievance';
    const AUTH_TOKEN = localStorage.getItem('authToken');
    const FIDUCIARY_ID = localStorage.getItem('fiduciary_id');

    const STATUS_LABELS = {
        NEW: 'New',
        AWAITING_VERIFICATION: 'Awaiting verification',
        IN_PROGRESS: 'In progress',
        AWAITING_SYSTEM_OWNER: 'Awaiting system owner',
        FORWARDED_TO_PARTNER: 'Forwarded to partner',
        CLOSED: 'Closed',
    };
    const STATUS_STYLES = {
        NEW: 'bg-blue-100 text-blue-700',
        AWAITING_VERIFICATION: 'bg-amber-100 text-amber-700',
        IN_PROGRESS: 'bg-teal-100 text-teal-700',
        AWAITING_SYSTEM_OWNER: 'bg-purple-100 text-purple-700',
        FORWARDED_TO_PARTNER: 'bg-slate-200 text-slate-700',
        CLOSED: 'bg-green-100 text-green-700',
    };
    // What closing a request as granted does to its row, said before the DPO saves.
    const GRANT_EFFECT = {
        NOMINATE_REQUEST: 'Fulfilled puts the nomination in force. Declined revokes it.',
        CORRECTION_REQUEST: 'Fulfilled marks the correction approved. Declined marks it rejected.',
    };

    let pending = [];         // from list_open_dpr_requests
    let rowsByRef = {};       // the pending rows, by request_ref
    let activeRef = null;     // the request a dialog is open on

    const $ = (id) => document.getElementById(id);

    function esc(s) {
        if (s == null) return '';
        return String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#x27;');
    }

    function handleLogout() {
        localStorage.clear();
        window.location.href = '../index.html';
    }

    function toggleSidebar() {
        $('sidebar').classList.toggle('open');
        $('backdrop').classList.toggle('active');
    }

    // One call to the grievance service. Returns null after a logout; throws with the
    // server's message otherwise.
    async function call(payload) {
        const response = await fetch(API_URL_DPR, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', 'Authorization': `Bearer ${AUTH_TOKEN}` },
            body: JSON.stringify(Object.assign({ fiduciary_id: FIDUCIARY_ID }, payload)),
        });
        let data = {};
        try { data = await response.json(); } catch (e) { data = {}; }
        if (response.status === 401 || data.status === 401) {
            alert('Session Expired: ' + (data.message || 'Authentication required.'));
            handleLogout();
            return null;
        }
        if (!response.ok) throw new Error(data.message || `The server answered ${response.status}.`);
        return data;
    }

    function day(value) {
        return value ? new Date(value).toLocaleDateString() : 'N/A';
    }

    function dayTime(value) {
        return value ? new Date(value).toLocaleString() : 'N/A';
    }

    function statusBadge(status) {
        const style = STATUS_STYLES[status] || 'bg-slate-100 text-slate-600';
        return `<span class="px-2 py-0.5 rounded-full text-[10px] font-black uppercase whitespace-nowrap ${style}">${esc(STATUS_LABELS[status] || status || 'N/A')}</span>`;
    }

    function deadlineText(row) {
        if (row.status === 'CLOSED') return '<span class="text-slate-400">Closed</span>';
        if (row.days_left == null) return '<span class="text-slate-400">No date</span>';
        const days = Number(row.days_left);
        if (days < 0) return `<span class="text-red-600 font-bold">${Math.abs(days)} days overdue</span>`;
        if (days <= 5) return `<span class="text-orange-600 font-bold">${days} days left</span>`;
        return `${days} days left`;
    }

    // ---- the pending requests -------------------------------------------------------

    async function loadRequests() {
        const tbody = $('request-table-body');
        tbody.innerHTML = '<tr><td colspan="6" class="p-6 text-center text-slate-400 italic">Loading requests...</td></tr>';
        $('list-count').textContent = '';
        try {
            const rows = await call({ _func: 'list_open_dpr_requests', limit: 500 });
            if (!rows) return;
            pending = Array.isArray(rows) ? rows : [];
            rowsByRef = {};
            pending.forEach((row) => { rowsByRef[row.request_ref] = row; });
            renderRequests();
        } catch (error) {
            console.error('Could not load the requests:', error);
            tbody.innerHTML = `<tr><td colspan="6" class="p-6 text-center text-red-600">Could not load the requests: ${esc(error.message)}</td></tr>`;
        }
    }

    // The pending rows of the chosen status (all of them when none is chosen), in the
    // order the server gives them: by status, then by what is due first.
    function renderRequests() {
        const tbody = $('request-table-body');
        const status = $('status-filter').value;
        const rows = status ? pending.filter((row) => row.status === status) : pending;
        tbody.innerHTML = '';
        if (rows.length === 0) {
            tbody.innerHTML = '<tr><td colspan="6" class="p-6 text-center text-slate-400 italic">No pending requests.</td></tr>';
        }
        rows.forEach((row) => tbody.appendChild(requestRow(row)));
        $('list-count').textContent = `${rows.length} request${rows.length === 1 ? '' : 's'}`;
    }

    function requestRow(row) {
        const tr = document.createElement('tr');
        tr.className = 'hover:bg-slate-50 transition-colors';
        tr.innerHTML = `
            <td class="px-4 py-3 font-mono text-xs font-bold text-slate-700">${esc(row.request_ref)}</td>
            <td class="px-4 py-3 font-bold text-slate-700">${esc(row.right_name || String(row.right_code || '').replace(/_/g, ' '))}</td>
            <td class="px-4 py-3 text-slate-500">${esc(day(row.submitted_at))}</td>
            <td class="px-4 py-3 font-semibold">${deadlineText(row)}</td>
            <td class="px-4 py-3">${statusBadge(row.status)}</td>
            <td class="px-4 py-3 whitespace-nowrap">
                <button type="button" class="view-btn text-indigo-600 hover:text-indigo-900 font-medium text-sm">View</button>
                <span class="text-slate-300 mx-1">|</span>
                <button type="button" class="status-btn text-teal-700 hover:text-teal-900 font-medium text-sm">Change status</button>
            </td>`;
        tr.querySelector('.view-btn').addEventListener('click', () => openView(row.request_ref));
        tr.querySelector('.status-btn').addEventListener('click', () => openStatus(row.request_ref));
        return tr;
    }

    // A logged reveal of the principal (and, for a nomination, the nominee) of the request
    // being viewed. Only a DPO or an administrator gets the button (reveal.js).
    function addReveal(d) {
        const principalEl = $('view-principal');
        const nomineeEl = $('view-nominee');
        if (!window.DpoReveal || !d.record_id || !principalEl) return;
        const btn = DpoReveal.button('revealRequest', {}, 'reveal-btn block text-[10px] text-amber-700 hover:text-amber-900 underline');
        if (!btn) return;
        btn.addEventListener('click', async () => {
            btn.disabled = true;
            const fields = await DpoReveal.fields(d.reveal_source, d.record_id, d.fiduciary_id);
            if (!fields || !principalEl.isConnected) { btn.disabled = false; return; }
            const pairs = [[principalEl, fields.user_id]];
            if (nomineeEl) pairs.push([nomineeEl, fields.nominee_id]);
            DpoReveal.show(pairs, [btn]);
        });
        principalEl.after(btn);
    }

    // ---- view ----------------------------------------------------------------------

    function field(label, valueHtml, wide) {
        return `<div class="${wide ? 'sm:col-span-2' : ''}"><p class="field-label">${esc(label)}</p><div class="field-value mt-0.5">${valueHtml}</div></div>`;
    }

    function logHtml(log) {
        if (!Array.isArray(log) || log.length === 0) return '<span class="text-slate-400">Nothing logged yet.</span>';
        return log.map((entry) => `
            <div class="log-entry">
                <span class="text-xs text-slate-400">${esc(dayTime(entry.at))}</span>
                <span class="text-xs font-bold text-slate-600 ml-1">${esc(String(entry.kind || '').replace(/_/g, ' '))}</span>
                <span class="text-xs text-slate-500 ml-1">${esc(entry.by || '')}</span>
                ${entry.status ? `<span class="text-xs text-slate-500 ml-1">to ${esc(STATUS_LABELS[entry.status] || entry.status)}</span>` : ''}
                ${entry.route ? `<span class="text-xs text-slate-500 ml-1">${esc(entry.route)}</span>` : ''}
                ${entry.text ? `<p class="text-sm text-slate-700 mt-0.5">${esc(entry.text)}</p>` : ''}
            </div>`).join('');
    }

    async function openView(requestRef) {
        activeRef = requestRef;
        $('view-title').textContent = requestRef;
        $('view-subtitle').textContent = '';
        $('view-body').innerHTML = '<p class="text-sm text-slate-400 italic sm:col-span-2">Loading...</p>';
        $('close-form').classList.add('hidden');
        $('view-modal').classList.add('open');
        try {
            const d = await call({ _func: 'get_dpr_request', request_ref: requestRef });
            if (!d || activeRef !== requestRef) return;
            const record = d.record || {};
            $('view-subtitle').textContent = d.right_name || d.right_code;
            const parts = [
                field('Status', statusBadge(d.status)),
                field('Deadline', `${esc(day(d.due_date))} &middot; ${deadlineText(d)}`),
                field('Principal', `<span id="view-principal" class="font-mono">${esc(d.user_id || 'N/A')}</span>`),
                field('Submitted', esc(dayTime(d.submitted_at)) + ` <span class="text-xs text-slate-400">via ${esc(d.source === 'WEB' ? 'the public form' : 'the application')}</span>`),
                field('Request', `<p class="whitespace-pre-wrap">${esc(d.request_details || '')}</p>`, true),
            ];
            if (d.record_table === 'nominations') {
                parts.push(field('Nominee', `<span id="view-nominee" class="font-mono">${esc(record.nominee_id || 'N/A')}</span>`));
                parts.push(field('Relationship', esc(record.relationship || 'Not given')));
                parts.push(field('Nomination', esc(d.record_status === 'ACTIVE' ? 'In force' : d.record_status === 'REVOKED' ? 'Revoked' : d.record_status === 'EXPIRED' ? 'Expired' : 'Pending review, not in force')));
            } else if (d.record_table === 'data_correction_requests') {
                parts.push(field('Field to correct', esc(record.field_name || 'N/A')));
                parts.push(field('Correction', esc(d.record_status || 'N/A')));
                if (record.resolution_note) parts.push(field('Resolution note', esc(record.resolution_note), true));
            } else {
                parts.push(field('Assigned to', esc(record.department || 'Unassigned')));
                parts.push(field('Ticket', esc(d.record_status || 'N/A')));
            }
            if (d.status === 'CLOSED') {
                parts.push(field('Outcome', esc(String(d.outcome || 'N/A').replace(/_/g, ' '))));
                parts.push(field('Closed', esc(dayTime(d.closed_at))));
                parts.push(field('Reason given', `<p class="whitespace-pre-wrap">${esc(d.outcome_reason || '')}</p>`, true));
            }
            if (Array.isArray(record.communication_log)) parts.push(field('Action log', logHtml(record.communication_log), true));
            $('view-body').innerHTML = parts.join('');
            addReveal(d);
            if (d.status !== 'CLOSED') showCloseForm(d);
        } catch (error) {
            console.error('Could not load the request:', error);
            $('view-body').innerHTML = `<p class="text-sm text-red-600 sm:col-span-2">Could not load the request: ${esc(error.message)}</p>`;
        }
    }

    function closeView() {
        $('view-modal').classList.remove('open');
    }

    // ---- outcome (in the view) -------------------------------------------------------

    // The outcome and its reason, asked for in the view of a request that is not closed.
    function showCloseForm(d) {
        $('view-outcome').value = 'FULFILLED';
        $('view-outcome-reason').value = '';
        $('view-outcome-hint').textContent = GRANT_EFFECT[d.right_code] || '';
        $('view-close-error').classList.add('hidden');
        $('close-form').classList.remove('hidden');
    }

    // Saving an outcome closes the request: an outcome is kept only on a closed request.
    async function saveOutcome(event) {
        event.preventDefault();
        const errorEl = $('view-close-error');
        const reason = $('view-outcome-reason').value.trim();
        if (!reason) {
            errorEl.textContent = 'Give the outcome reason the person will be told.';
            errorEl.classList.remove('hidden');
            $('view-outcome-reason').focus();
            return;
        }
        const save = $('view-close-save');
        save.disabled = true;
        errorEl.classList.add('hidden');
        try {
            const result = await call({
                _func: 'update_dpr_request_status',
                request_ref: activeRef,
                status: 'CLOSED',
                outcome: $('view-outcome').value,
                outcome_reason: reason,
            });
            if (!result) return;
            closeView();
            await loadRequests();
        } catch (error) {
            console.error('Could not save the outcome:', error);
            errorEl.textContent = error.message;
            errorEl.classList.remove('hidden');
        } finally {
            save.disabled = false;
        }
    }

    // ---- status --------------------------------------------------------------------

    function syncCloseFields() {
        const closing = $('new-status').value === 'CLOSED';
        $('close-fields').classList.toggle('hidden', !closing);
        const row = rowsByRef[activeRef] || {};
        $('outcome-hint').textContent = closing ? (GRANT_EFFECT[row.right_code] || '') : '';
    }

    function openStatus(requestRef) {
        activeRef = requestRef;
        const row = rowsByRef[requestRef] || {};
        $('status-subtitle').textContent = `${requestRef} · now ${STATUS_LABELS[row.status] || row.status || 'unknown'}`;
        $('new-status').value = row.status && STATUS_LABELS[row.status] ? row.status : 'IN_PROGRESS';
        $('outcome').value = 'FULFILLED';
        $('outcome-reason').value = '';
        $('status-error').classList.add('hidden');
        syncCloseFields();
        $('status-modal').classList.add('open');
        $('new-status').focus();
    }

    function closeStatus() {
        $('status-modal').classList.remove('open');
    }

    async function saveStatus(event) {
        event.preventDefault();
        const errorEl = $('status-error');
        const status = $('new-status').value;
        const payload = { _func: 'update_dpr_request_status', request_ref: activeRef, status };
        if (status === 'CLOSED') {
            payload.outcome = $('outcome').value;
            payload.outcome_reason = $('outcome-reason').value.trim();
            if (!payload.outcome_reason) {
                errorEl.textContent = 'Give the reason the person will be told.';
                errorEl.classList.remove('hidden');
                $('outcome-reason').focus();
                return;
            }
        }
        const save = $('status-save');
        save.disabled = true;
        errorEl.classList.add('hidden');
        try {
            const result = await call(payload);
            if (!result) return;
            closeStatus();
            closeView();
            await loadRequests();
        } catch (error) {
            console.error('Could not change the status:', error);
            errorEl.textContent = error.message;
            errorEl.classList.remove('hidden');
        } finally {
            save.disabled = false;
        }
    }

    // ---- wiring --------------------------------------------------------------------

    const clickHandlers = {
        toggleSidebar,
        handleLogout,
        closeView,
        closeStatus,
        statusFromView: () => { const ref = activeRef; closeView(); if (ref) openStatus(ref); },
    };
    document.querySelectorAll('[data-action]').forEach((el) => {
        const fn = clickHandlers[el.getAttribute('data-action')];
        if (fn) el.addEventListener('click', (e) => { e.preventDefault(); fn(el, e); });
    });
    $('status-filter').addEventListener('change', renderRequests);
    $('new-status').addEventListener('change', syncCloseFields);
    $('status-form').addEventListener('submit', saveStatus);
    $('close-form').addEventListener('submit', saveOutcome);
    // A click on the dimmed area, or Escape, closes the dialog that is open.
    ['view-modal', 'status-modal'].forEach((id) => {
        $(id).addEventListener('click', (e) => { if (e.target === $(id)) $(id).classList.remove('open'); });
    });
    document.addEventListener('keydown', (e) => {
        if (e.key === 'Escape') { closeStatus(); closeView(); }
    });

    // Operators are restricted from policy authoring and system settings.
    if (localStorage.getItem('role') === 'OPERATOR') {
        document.querySelectorAll('a[href="policies.html"], a[href="settings.html"]').forEach((el) => el.remove());
    }
    $('username').textContent = localStorage.getItem('username') || 'DPO User';

    // A link from the dashboard names the request in the address: grievances.html#<reference>
    loadRequests().then(() => {
        const wanted = decodeURIComponent(window.location.hash.replace(/^#/, ''));
        if (rowsByRef[wanted]) openView(wanted);
    });
})();
