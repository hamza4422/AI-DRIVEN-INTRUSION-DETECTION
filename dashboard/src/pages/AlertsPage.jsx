import { useState, useEffect, useRef, useCallback } from 'react';
import { C } from '../theme';
import { Badge, Btn, EmptyState, Spinner, SectionCard } from '../components/UI';
import api from '../api';

// ─── Attack type metadata ─────────────────────────────────────────────────────
const ATTACK_META = {
  sql_injection:    { icon: '💉', label: 'SQL Injection',    color: '#DC2626' },
  xss:              { icon: '📜', label: 'XSS',              color: '#D97706' },
  path_traversal:   { icon: '📂', label: 'Path Traversal',   color: '#7C3AED' },
  command_injection:{ icon: '⚡', label: 'Command Injection', color: '#DC2626' },
  brute_force:      { icon: '🔨', label: 'Brute Force',      color: '#DC2626' },
  ssrf:             { icon: '🌐', label: 'SSRF',             color: '#0284C7' },
  xxe:              { icon: '📄', label: 'XXE',              color: '#7C3AED' },
  ssti:             { icon: '🖥️', label: 'SSTI',             color: '#DC2626' },
  malicious_upload: { icon: '📤', label: 'Malicious Upload', color: '#9333EA' },
  business_logic:   { icon: '🔀', label: 'Business Logic',   color: '#D97706' },
  open_redirect:    { icon: '↩️', label: 'Open Redirect',    color: '#D97706' },
  csrf:             { icon: '🎭', label: 'CSRF',             color: '#D97706' },
  info_disclosure:  { icon: '🔍', label: 'Info Disclosure',  color: '#0284C7' },
  forced_browsing:  { icon: '🗺️', label: 'Forced Browsing',  color: '#6B7280' },
  anomaly:          { icon: '🧠', label: 'Anomaly (ML)',     color: '#7C3AED' },
};

const getMeta = (type) => ATTACK_META[type] || { icon: '⚠️', label: type?.replace(/_/g, ' ') || 'Unknown', color: '#6B7280' };

const RISK_OPTS   = ['all','critical','high','medium','low'];
const STATUS_OPTS = ['all','open','investigating','resolved','false_positive'];
const ATTACK_OPTS = ['all', ...Object.keys(ATTACK_META)];

const inputStyle = {
  padding: '7px 10px', borderRadius: 8, border: `1px solid ${C.border}`,
  fontSize: 12, color: C.textPrimary, background: C.surface, outline: 'none',
};

// ─── Grouped Alert Row ────────────────────────────────────────────────────────
function GroupedRow({ group, onExpand, onSelectAlert, selectedAlert }) {
  const meta = getMeta(group.attack_type);
  const riskColor = { critical: C.danger, high: '#D97706', medium: '#D97706', low: C.success }[group.max_risk] || C.textMuted;
  const isExpanded = group.expanded;

  return (
    <>
      {/* Group header row */}
      <tr
        onClick={onExpand}
        style={{
          cursor: 'pointer',
          background: isExpanded ? `${C.accent}08` : C.surfaceAlt,
          borderBottom: `1px solid ${C.border}`,
          transition: 'background 0.15s',
        }}
        onMouseEnter={e => { if (!isExpanded) e.currentTarget.style.background = C.surfaceAlt; }}
        onMouseLeave={e => { if (!isExpanded) e.currentTarget.style.background = C.surface; }}
      >
        {/* Expand arrow */}
        <td style={{ padding: '10px 8px 10px 14px', width: 28 }}>
          <span style={{
            display: 'inline-block', fontSize: 10, color: C.textMuted,
            transform: isExpanded ? 'rotate(90deg)' : 'rotate(0deg)',
            transition: 'transform 0.2s',
          }}>▶</span>
        </td>

        {/* Attack type */}
        <td style={{ padding: '10px 14px' }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
            <span style={{
              width: 32, height: 32, borderRadius: 8,
              background: meta.color + '18',
              display: 'flex', alignItems: 'center', justifyContent: 'center',
              fontSize: 16, flexShrink: 0,
            }}>{meta.icon}</span>
            <div>
              <div style={{ fontWeight: 700, fontSize: 13, color: C.textPrimary }}>{meta.label}</div>
              <div style={{ fontSize: 11, color: C.textMuted, marginTop: 1 }}>
                {group.unique_ips} IP{group.unique_ips > 1 ? 's' : ''} involved
              </div>
            </div>
          </div>
        </td>

        {/* Count badge */}
        <td style={{ padding: '10px 14px' }}>
          <span style={{
            background: meta.color + '18', color: meta.color,
            border: `1px solid ${meta.color}40`,
            padding: '4px 10px', borderRadius: 20, fontSize: 13, fontWeight: 800,
          }}>
            {group.count} alert{group.count > 1 ? 's' : ''}
          </span>
        </td>

        {/* Max risk */}
        <td style={{ padding: '10px 14px' }}>
          <Badge type={group.max_risk}>{group.max_risk}</Badge>
        </td>

        {/* Top IPs */}
        <td style={{ padding: '10px 14px' }}>
          <div style={{ display: 'flex', flexDirection: 'column', gap: 2 }}>
            {group.top_ips.slice(0, 3).map(({ ip, count }) => (
              <div key={ip} style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
                <span style={{ fontFamily: 'monospace', fontSize: 11, color: C.textSecondary }}>{ip}</span>
                {count > 1 && (
                  <span style={{
                    fontSize: 10, fontWeight: 700, color: meta.color,
                    background: meta.color + '15', padding: '1px 5px', borderRadius: 4,
                  }}>×{count}</span>
                )}
              </div>
            ))}
            {group.unique_ips > 3 && (
              <span style={{ fontSize: 10, color: C.textMuted }}>+{group.unique_ips - 3} more</span>
            )}
          </div>
        </td>


        {/* Time range */}
        <td style={{ padding: '10px 14px' }}>
          <div style={{ fontSize: 11, color: C.textMuted }}>
            <div>{new Date(group.first_seen).toLocaleTimeString()}</div>
            <div style={{ color: C.textMuted + '80' }}>→ {new Date(group.last_seen).toLocaleTimeString()}</div>
          </div>
        </td>
      </tr>

      {/* Expanded individual alerts */}
      {isExpanded && group.alerts.map((a, idx) => (
        <tr
          key={a.alert_id}
          onClick={() => onSelectAlert(a)}
          style={{
            cursor: 'pointer',
            background: selectedAlert?.alert_id === a.alert_id ? C.accentBg : idx % 2 === 0 ? '#FAFBFC' : C.surface,
            borderBottom: `1px solid ${C.border}40`,
            transition: 'background 0.1s',
            opacity: a.status === 'false_positive' ? 0.5 : 1,
          }}
          onMouseEnter={e => { if (selectedAlert?.alert_id !== a.alert_id) e.currentTarget.style.background = C.accentBg + '80'; }}
          onMouseLeave={e => { if (selectedAlert?.alert_id !== a.alert_id) e.currentTarget.style.background = idx % 2 === 0 ? '#FAFBFC' : C.surface; }}
        >
          <td style={{ padding: '8px 8px 8px 14px', width: 28 }}>
            <div style={{ width: 2, height: '100%', background: meta.color + '60', marginLeft: 10 }} />
          </td>
          <td style={{ padding: '8px 14px' }}>
            <div style={{ paddingLeft: 40, fontSize: 12, color: C.textMuted }}>
              #{idx + 1} — Alert ID: <span style={{ fontFamily: 'monospace', fontSize: 11 }}>{a.alert_id.slice(-8)}</span>
            </div>
          </td>
          <td style={{ padding: '8px 14px' }}>
            <Badge type={a.status}>{a.status?.replace(/_/g, ' ')}</Badge>
          </td>
          <td style={{ padding: '8px 14px' }}>
            <Badge type={a.risk_level}>{a.risk_level}</Badge>
          </td>
          <td style={{ padding: '8px 14px' }}>
            <span style={{ fontFamily: 'monospace', fontSize: 11, color: C.textSecondary }}>{a.entity_ip || '—'}</span>
          </td>

          <td style={{ padding: '8px 14px', fontSize: 11, color: C.textMuted }}>
            {a.created_at ? new Date(a.created_at).toLocaleString() : '—'}
          </td>
        </tr>
      ))}
    </>
  );
}

// ─── Alert Detail Panel ───────────────────────────────────────────────────────
function DetailPanel({ alert, onClose, onUpdateStatus, onDelete, saving }) {
  const [note, setNote] = useState('');
  const [confirmDel, setConfirmDel] = useState(false);
  const [deleting, setDeleting] = useState(false);
  const meta = getMeta(alert.suspected_attack_type);

  const handleDelete = async () => {
    setDeleting(true);
    await onDelete(alert.alert_id);
    setDeleting(false);
  };

  return (
    <div style={{
      width: 340, background: C.surface, border: `1px solid ${C.border}`,
      borderRadius: 12, padding: 20, display: 'flex', flexDirection: 'column',
      gap: 14, overflowY: 'auto', boxShadow: '0 1px 4px rgba(15,39,68,0.06)', flexShrink: 0,
    }}>
      {/* Header */}
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start' }}>
        <div>
          <div style={{ display: 'flex', alignItems: 'center', gap: 8, marginBottom: 8 }}>
            <span style={{
              width: 36, height: 36, borderRadius: 10,
              background: meta.color + '18',
              display: 'flex', alignItems: 'center', justifyContent: 'center', fontSize: 18,
            }}>{meta.icon}</span>
            <div>
              <h3 style={{ margin: 0, fontSize: 15, fontWeight: 700, color: C.textPrimary }}>{meta.label}</h3>
              <div style={{ display: 'flex', gap: 4, marginTop: 3 }}>
                <Badge type={alert.risk_level}>{alert.risk_level}</Badge>
                <Badge type={alert.status}>{alert.status?.replace(/_/g, ' ')}</Badge>
              </div>
            </div>
          </div>
        </div>
        <button onClick={onClose} style={{ background: 'none', border: 'none', cursor: 'pointer', fontSize: 18, color: C.textMuted }}>✕</button>
      </div>

      {/* Details grid */}
      <div style={{ display: 'flex', flexDirection: 'column', gap: 1 }}>
        {[
          ['IP Address', alert.entity_ip, true],
          ['Attack Stage', alert.attack_stage, false],
          ['Anomaly Score', `${Math.round((alert.anomaly_score || 0) * 100)}%`, false],
          ['Confidence', `${Math.round((alert.confidence_score || 0) * 100)}%`, false],
          ['Model', alert.model_version, true],
          ['Detected', alert.created_at ? new Date(alert.created_at).toLocaleString() : '—', false],
        ].map(([k, v, mono]) => (
          <div key={k} style={{ display: 'flex', justifyContent: 'space-between', padding: '8px 0', borderBottom: `1px solid ${C.border}`, gap: 8 }}>
            <span style={{ fontSize: 12, color: C.textMuted, fontWeight: 500, flexShrink: 0 }}>{k}</span>
            <span style={{ fontSize: 12, fontWeight: 600, color: C.textPrimary, textAlign: 'right', wordBreak: 'break-all', fontFamily: mono ? 'monospace' : 'inherit' }}>{v || '—'}</span>
          </div>
        ))}
      </div>



      {/* Explanation */}
      {alert.explanation_summary && (
        <div style={{ background: '#F0F9FF', border: '1px solid #BAE6FD', borderRadius: 8, padding: '10px 14px' }}>
          <div style={{ fontSize: 11, fontWeight: 700, color: '#0284C7', marginBottom: 4, textTransform: 'uppercase', letterSpacing: '0.05em' }}>🧠 AI Analysis</div>
          <pre style={{ margin: 0, fontSize: 11, color: '#075985', lineHeight: 1.6, whiteSpace: 'pre-wrap', fontFamily: 'inherit' }}>
            {alert.explanation_summary}
          </pre>
        </div>
      )}

      {/* Change Status */}
      <div>
        <div style={{ fontSize: 12, color: C.textMuted, fontWeight: 600, marginBottom: 8, textTransform: 'uppercase', letterSpacing: '0.05em' }}>Change Status</div>
        <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap' }}>
          {['open', 'investigating', 'resolved', 'false_positive'].map(s => (
            <button key={s}
              disabled={saving || alert.status === s}
              onClick={() => onUpdateStatus(alert.alert_id, s)}
              style={{
                padding: '5px 10px', borderRadius: 7, fontSize: 11, fontWeight: 500,
                border: `1px solid ${alert.status === s ? C.accent : C.border}`,
                background: alert.status === s ? C.accentBg : C.surfaceAlt,
                color: alert.status === s ? C.accent : C.textSecondary,
                cursor: saving || alert.status === s ? 'default' : 'pointer',
                textTransform: 'capitalize',
              }}>
              {s.replace(/_/g, ' ')}
            </button>
          ))}
        </div>
      </div>

      {/* Note */}
      <div>
        <div style={{ fontSize: 12, color: C.textMuted, fontWeight: 600, marginBottom: 6, textTransform: 'uppercase', letterSpacing: '0.05em' }}>Add Note</div>
        <textarea
          value={note}
          onChange={e => setNote(e.target.value)}
          placeholder="Investigation notes…"
          rows={3}
          style={{ width: '100%', padding: '8px 10px', borderRadius: 8, border: `1px solid ${C.border}`, fontSize: 12, color: C.textPrimary, background: C.surfaceAlt, outline: 'none', resize: 'vertical', fontFamily: 'inherit', boxSizing: 'border-box' }}
        />
        <Btn
          onClick={async () => {
            if (!note.trim()) return;
            await api.addAlertNote(alert.alert_id, note);
            setNote('');
          }}
          disabled={saving || !note.trim()}
          size="sm" style={{ marginTop: 6 }}>
          💾 Save Note
        </Btn>
      </div>

      {/* Delete */}
      <div style={{ marginTop: 'auto', paddingTop: 12, borderTop: `1px solid ${C.border}` }}>
        {!confirmDel ? (
          <button onClick={() => setConfirmDel(true)}
            style={{ width: '100%', padding: 9, borderRadius: 8, border: `1px solid ${C.danger}40`, background: C.dangerBg, color: C.danger, fontSize: 12, fontWeight: 600, cursor: 'pointer' }}>
            🗑️ Delete Alert
          </button>
        ) : (
          <div style={{ background: C.dangerBg, border: `1px solid ${C.danger}40`, borderRadius: 10, padding: '12px 14px' }}>
            <div style={{ fontSize: 12, color: C.danger, fontWeight: 600, marginBottom: 10 }}>⚠️ Delete permanently?</div>
            <div style={{ display: 'flex', gap: 8 }}>
              <button onClick={handleDelete} disabled={deleting}
                style={{ flex: 1, padding: 7, borderRadius: 7, border: 'none', background: C.danger, color: '#fff', fontSize: 12, fontWeight: 700, cursor: 'pointer' }}>
                {deleting ? 'Deleting…' : 'Yes, Delete'}
              </button>
              <button onClick={() => setConfirmDel(false)}
                style={{ flex: 1, padding: 7, borderRadius: 7, border: `1px solid ${C.border}`, background: C.surface, color: C.textSecondary, fontSize: 12, fontWeight: 500, cursor: 'pointer' }}>
                Cancel
              </button>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}

// ─── Attack Summary Bar (shown when >50 alerts of same type) ──────────────────
function AttackSummaryBanner({ alerts }) {
  // Count by attack type
  const counts = {};
  alerts.forEach(a => {
    const t = a.suspected_attack_type || 'unknown';
    counts[t] = (counts[t] || 0) + 1;
  });
  const sorted = Object.entries(counts).sort((a, b) => b[1] - a[1]);
  const dominant = sorted[0];
  if (!dominant || dominant[1] < 20) return null;

  const meta = getMeta(dominant[0]);
  const pct = Math.round((dominant[1] / alerts.length) * 100);

  return (
    <div style={{
      background: meta.color + '10',
      border: `1px solid ${meta.color}30`,
      borderRadius: 10, padding: '10px 16px',
      display: 'flex', alignItems: 'center', gap: 12,
    }}>
      <span style={{ fontSize: 22 }}>{meta.icon}</span>
      <div style={{ flex: 1 }}>
        <div style={{ fontSize: 13, fontWeight: 700, color: meta.color }}>
          ⚠️ Attack Surge Detected — {meta.label}
        </div>
        <div style={{ fontSize: 11, color: C.textMuted, marginTop: 2 }}>
          {dominant[1]} alerts ({pct}% of total) from {new Set(alerts.filter(a => a.suspected_attack_type === dominant[0]).map(a => a.entity_ip)).size} unique IPs.
          Use <strong>Group View</strong> for a clear summary.
        </div>
      </div>
      <div style={{ display: 'flex', gap: 4 }}>
        {sorted.slice(0, 4).map(([type, count]) => {
          const m = getMeta(type);
          return (
            <div key={type} style={{
              background: m.color + '15', border: `1px solid ${m.color}30`,
              borderRadius: 8, padding: '4px 8px', textAlign: 'center',
            }}>
              <div style={{ fontSize: 14 }}>{m.icon}</div>
              <div style={{ fontSize: 10, fontWeight: 700, color: m.color }}>{count}</div>
            </div>
          );
        })}
      </div>
    </div>
  );
}

// ─── Main AlertsPage ──────────────────────────────────────────────────────────
export default function AlertsPage({ globalSearch }) {
  const [alerts, setAlerts]         = useState([]);
  const [loading, setLoading]       = useState(true);
  const [selected, setSelected]     = useState(null);
  const [viewMode, setViewMode]     = useState('grouped'); // 'grouped' | 'flat'
  const [risk, setRisk]             = useState('all');
  const [status, setStatus]         = useState('all');
  const [attack, setAttack]         = useState('all');
  const [search, setSearch]         = useState('');
  const [dateFrom, setDateFrom]     = useState('');
  const [dateTo, setDateTo]         = useState('');
  const [saving, setSaving]         = useState(false);
  const [expandedGroups, setExpanded] = useState({});
  const [page, setPage]             = useState(1);
  const intervalRef                 = useRef(null);
  const PAGE_SIZE                   = 50;

  const loadAlerts = useCallback(() => {
    api.getAlerts({ ordering: '-created_at' })
      .then(r => {
        setAlerts(r.data?.results || r.data || []);
        setLoading(false);
      })
      .catch(() => setLoading(false));
  }, []);

  useEffect(() => {
    setLoading(true);
    loadAlerts();
    clearInterval(intervalRef.current);
    intervalRef.current = setInterval(loadAlerts, 5000);
    return () => clearInterval(intervalRef.current);
  }, [loadAlerts]);

  // ── Filtering ─────────────────────────────────────────────────
  const filtered = alerts.filter(a => {
    if (risk !== 'all' && a.risk_level !== risk) return false;
    if (status !== 'all' && a.status !== status) return false;
    if (attack !== 'all' && a.suspected_attack_type !== attack) return false;
    if (dateFrom && new Date(a.created_at) < new Date(dateFrom)) return false;
    if (dateTo && new Date(a.created_at) > new Date(dateTo + 'T23:59:59')) return false;
    const q = (globalSearch || search).toLowerCase().trim();
    if (q) {
      const hay = [a.entity_ip, a.risk_level, a.suspected_attack_type, a.status, a.attack_stage].join(' ').toLowerCase();
      if (!hay.includes(q)) return false;
    }
    return true;
  });

  // ── Grouping logic ────────────────────────────────────────────
  const groups = (() => {
    const map = {};
    filtered.forEach(a => {
      const key = a.suspected_attack_type || 'unknown';
      if (!map[key]) {
        map[key] = {
          attack_type: key,
          alerts: [],
          count: 0,
          unique_ips: 0,
          top_ips: {},
          max_risk: 'low',
          avg_score: 0,
          first_seen: a.created_at,
          last_seen: a.created_at,
          expanded: expandedGroups[key] || false,
        };
      }
      const g = map[key];
      g.alerts.push(a);
      g.count++;
      g.top_ips[a.entity_ip] = (g.top_ips[a.entity_ip] || 0) + 1;
      g.avg_score += (a.anomaly_score || 0);
      const riskOrder = { critical: 4, high: 3, medium: 2, low: 1 };
      if ((riskOrder[a.risk_level] || 0) > (riskOrder[g.max_risk] || 0)) g.max_risk = a.risk_level;
      if (new Date(a.created_at) < new Date(g.first_seen)) g.first_seen = a.created_at;
      if (new Date(a.created_at) > new Date(g.last_seen))  g.last_seen  = a.created_at;
    });

    return Object.values(map).map(g => {
      g.avg_score = g.avg_score / g.count;
      const ipEntries = Object.entries(g.top_ips).sort((a, b) => b[1] - a[1]);
      g.top_ips = ipEntries.map(([ip, count]) => ({ ip, count }));
      g.unique_ips = ipEntries.length;
      return g;
    }).sort((a, b) => {
      const riskOrder = { critical: 4, high: 3, medium: 2, low: 1 };
      return (riskOrder[b.max_risk] || 0) - (riskOrder[a.max_risk] || 0) || b.count - a.count;
    });
  })();

  const toggleGroup = (key) => setExpanded(prev => ({ ...prev, [key]: !prev[key] }));

  // ── Pagination (flat view only) ───────────────────────────────
  const totalPages = Math.ceil(filtered.length / PAGE_SIZE);
  const paginated  = filtered.slice((page - 1) * PAGE_SIZE, page * PAGE_SIZE);

  // ── Actions ───────────────────────────────────────────────────
  const updateStatus = async (alertId, newStatus) => {
    setSaving(true);
    try {
      await api.updateAlert(alertId, { status: newStatus });
      setAlerts(prev => prev.map(a => a.alert_id === alertId ? { ...a, status: newStatus } : a));
      if (selected?.alert_id === alertId) setSelected(prev => ({ ...prev, status: newStatus }));
    } catch (e) { console.error(e); }
    setSaving(false);
  };

  const deleteAlert = async (alertId) => {
    try {
      await api.deleteAlert(alertId);
      setAlerts(prev => prev.filter(a => a.alert_id !== alertId));
      setSelected(null);
    } catch (e) { console.error(e); }
  };

  const hasFilters = risk !== 'all' || status !== 'all' || attack !== 'all' || search || dateFrom || dateTo;
  const resetFilters = () => { setRisk('all'); setStatus('all'); setAttack('all'); setSearch(''); setDateFrom(''); setDateTo(''); setPage(1); };

  return (
    <div style={{ display: 'flex', gap: 16, height: 'calc(100vh - 104px)' }}>

      {/* ── Left: Table area ──────────────────────────────────── */}
      <div style={{ flex: 1, display: 'flex', flexDirection: 'column', gap: 12, minWidth: 0 }}>

        {/* Attack surge banner */}
        {!loading && <AttackSummaryBanner alerts={filtered} />}

        {/* Filters + view toggle bar */}
        <div style={{
          background: C.surface, border: `1px solid ${C.border}`, borderRadius: 12,
          padding: '12px 16px', display: 'flex', gap: 8, flexWrap: 'wrap',
          alignItems: 'center', boxShadow: '0 1px 4px rgba(15,39,68,0.06)',
        }}>
          {/* Search */}
          <div style={{ position: 'relative', minWidth: 180 }}>
            <span style={{ position: 'absolute', left: 8, top: '50%', transform: 'translateY(-50%)', fontSize: 12, color: C.textMuted }}>🔍</span>
            <input
              value={search}
              onChange={e => { setSearch(e.target.value); setPage(1); }}
              placeholder="Search alerts…"
              style={{ ...inputStyle, paddingLeft: 26, width: '100%' }}
            />
          </div>

          {/* Filters */}
          <select value={risk}   onChange={e => { setRisk(e.target.value);   setPage(1); }} style={inputStyle}>
            {RISK_OPTS.map(o => <option key={o} value={o}>{o === 'all' ? 'All Risk' : o.charAt(0).toUpperCase() + o.slice(1)}</option>)}
          </select>
          <select value={status} onChange={e => { setStatus(e.target.value); setPage(1); }} style={inputStyle}>
            {STATUS_OPTS.map(o => <option key={o} value={o}>{o === 'all' ? 'All Status' : o.replace(/_/g, ' ')}</option>)}
          </select>
          <select value={attack} onChange={e => { setAttack(e.target.value); setPage(1); }} style={inputStyle}>
            {ATTACK_OPTS.map(o => <option key={o} value={o}>{o === 'all' ? 'All Types' : getMeta(o).label}</option>)}
          </select>

          <input type="date" value={dateFrom} onChange={e => setDateFrom(e.target.value)} style={inputStyle} />
          <span style={{ fontSize: 11, color: C.textMuted }}>→</span>
          <input type="date" value={dateTo}   onChange={e => setDateTo(e.target.value)}   style={inputStyle} />

          {hasFilters && (
            <button onClick={resetFilters}
              style={{ ...inputStyle, color: C.danger, borderColor: C.danger + '40', cursor: 'pointer' }}>
              ✕ Reset
            </button>
          )}

          {/* Spacer */}
          <div style={{ marginLeft: 'auto', display: 'flex', alignItems: 'center', gap: 8 }}>
            <span style={{ fontSize: 12, color: C.textMuted, whiteSpace: 'nowrap' }}>
              {filtered.length} / {alerts.length}
            </span>

            {/* View mode toggle */}
            <div style={{
              display: 'flex', border: `1px solid ${C.border}`,
              borderRadius: 8, overflow: 'hidden',
            }}>
              {[
                { mode: 'grouped', label: '⊞ Group', title: 'Group by attack type' },
                { mode: 'flat',    label: '☰ List',  title: 'Show individual alerts' },
              ].map(({ mode, label, title }) => (
                <button key={mode} title={title} onClick={() => setViewMode(mode)} style={{
                  padding: '6px 12px', fontSize: 11, fontWeight: 600, cursor: 'pointer',
                  border: 'none', transition: 'all 0.15s',
                  background: viewMode === mode ? C.accent : C.surface,
                  color: viewMode === mode ? '#fff' : C.textMuted,
                }}>{label}</button>
              ))}
            </div>
          </div>
        </div>

        {/* Table */}
        <div style={{
          background: C.surface, border: `1px solid ${C.border}`, borderRadius: 12,
          overflow: 'auto', flex: 1, boxShadow: '0 1px 4px rgba(15,39,68,0.06)',
        }}>
          {loading ? <Spinner /> : filtered.length === 0 ? (
            <EmptyState
              icon={hasFilters ? '🔍' : '✅'}
              title={hasFilters ? 'No alerts match filters' : 'No alerts yet'}
              sub={hasFilters ? 'Try adjusting your filters' : 'System is monitoring...'}
            />
          ) : viewMode === 'grouped' ? (
            /* ── GROUPED VIEW ── */
            <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: 13 }}>
              <thead style={{ position: 'sticky', top: 0, zIndex: 1 }}>
                <tr>
                  <th style={{ width: 28, ...thStyle }}></th>
                  {['Attack Type', 'Count', 'Max Risk', 'Source IPs', 'Time Range'].map(h => (
                    <th key={h} style={thStyle}>{h}</th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {groups.map(group => (
                  <GroupedRow
                    key={group.attack_type}
                    group={{ ...group, expanded: expandedGroups[group.attack_type] || false }}
                    onExpand={() => toggleGroup(group.attack_type)}
                    onSelectAlert={setSelected}
                    selectedAlert={selected}
                  />
                ))}
              </tbody>
            </table>
          ) : (
            /* ── FLAT LIST VIEW ── */
            <>
              <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: 13 }}>
                <thead style={{ position: 'sticky', top: 0, zIndex: 1 }}>
                  <tr>
                    {['Risk', 'Attack Type', 'IP Address', 'Status', 'Stage', 'Detected At'].map(h => (
                      <th key={h} style={thStyle}>{h}</th>
                    ))}
                  </tr>
                </thead>
                <tbody>
                  {paginated.map(a => {
                    const meta = getMeta(a.suspected_attack_type);
                    return (
                      <tr key={a.alert_id}
                        onClick={() => setSelected(a)}
                        style={{
                          cursor: 'pointer',
                          background: selected?.alert_id === a.alert_id ? C.accentBg : 'transparent',
                          borderBottom: `1px solid ${C.border}`,
                          transition: 'background 0.1s',
                          opacity: a.status === 'false_positive' ? 0.5 : 1,
                        }}
                        onMouseEnter={e => { if (selected?.alert_id !== a.alert_id) e.currentTarget.style.background = C.surfaceAlt; }}
                        onMouseLeave={e => { if (selected?.alert_id !== a.alert_id) e.currentTarget.style.background = 'transparent'; }}
                      >
                        <td style={{ padding: '10px 14px' }}><Badge type={a.risk_level}>{a.risk_level}</Badge></td>
                        <td style={{ padding: '10px 14px' }}>
                          <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
                            <span style={{ fontSize: 14 }}>{meta.icon}</span>
                            <span style={{ fontWeight: 500, color: C.textPrimary }}>{meta.label}</span>
                          </div>
                        </td>
                        <td style={{ padding: '10px 14px', fontFamily: 'monospace', fontSize: 12, color: C.textSecondary }}>{a.entity_ip || '—'}</td>
                        <td style={{ padding: '10px 14px' }}><Badge type={a.status}>{a.status?.replace(/_/g, ' ')}</Badge></td>
                        <td style={{ padding: '10px 14px', fontSize: 12, color: C.textMuted, textTransform: 'capitalize' }}>{a.attack_stage || '—'}</td>
                        <td style={{ padding: '10px 14px', fontSize: 11, color: C.textMuted }}>{a.created_at ? new Date(a.created_at).toLocaleString() : '—'}</td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>

              {/* Pagination */}
              {totalPages > 1 && (
                <div style={{
                  display: 'flex', alignItems: 'center', justifyContent: 'center',
                  gap: 8, padding: '12px 16px', borderTop: `1px solid ${C.border}`,
                  background: C.surfaceAlt,
                }}>
                  <button onClick={() => setPage(p => Math.max(1, p - 1))} disabled={page === 1}
                    style={{ ...paginBtn, opacity: page === 1 ? 0.4 : 1 }}>← Prev</button>
                  <span style={{ fontSize: 12, color: C.textMuted }}>
                    Page {page} of {totalPages} ({filtered.length} total)
                  </span>
                  <button onClick={() => setPage(p => Math.min(totalPages, p + 1))} disabled={page === totalPages}
                    style={{ ...paginBtn, opacity: page === totalPages ? 0.4 : 1 }}>Next →</button>
                </div>
              )}
            </>
          )}
        </div>
      </div>

      {/* ── Right: Detail Panel ─────────────────────────────────── */}
      {selected && (
        <DetailPanel
          alert={selected}
          onClose={() => setSelected(null)}
          onUpdateStatus={updateStatus}
          onDelete={deleteAlert}
          saving={saving}
        />
      )}
    </div>
  );
}

// ─── Shared styles ────────────────────────────────────────────────────────────
const thStyle = {
  padding: '10px 14px', fontSize: 11, fontWeight: 600, color: '#8A9BB0',
  textAlign: 'left', textTransform: 'uppercase', letterSpacing: '0.06em',
  background: '#F8FAFC', borderBottom: '1px solid #DDE3EC',
};

const paginBtn = {
  padding: '6px 14px', borderRadius: 7, border: '1px solid #DDE3EC',
  background: '#fff', color: '#4A6080', fontSize: 12, fontWeight: 600, cursor: 'pointer',
};