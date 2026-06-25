import { useState, useEffect, useRef, useCallback } from 'react';
import {
  AreaChart, Area, BarChart, Bar,
  XAxis, YAxis, CartesianGrid, Tooltip, Legend, ResponsiveContainer, Cell,
} from 'recharts';
import { C } from '../theme';
import { StatCard, SectionCard, Badge } from '../components/UI';
import api from '../api';

// ─── Constants ────────────────────────────────────────────────────────────────
const ATTACK_META = {
  sql_injection:    { icon: '💉', color: '#DC2626', label: 'SQL Injection' },
  xss:              { icon: '📜', color: '#D97706', label: 'XSS' },
  brute_force:      { icon: '🔨', color: '#DC2626', label: 'Brute Force' },
  path_traversal:   { icon: '📂', color: '#7C3AED', label: 'Path Traversal' },
  command_injection:{ icon: '⚡', color: '#DC2626', label: 'Command Injection' },
  ssrf:             { icon: '🌐', color: '#0284C7', label: 'SSRF' },
  xxe:              { icon: '📄', color: '#7C3AED', label: 'XXE' },
  ssti:             { icon: '🖥️', color: '#DC2626', label: 'SSTI' },
  malicious_upload: { icon: '📤', color: '#9333EA', label: 'Malicious Upload' },
  business_logic:   { icon: '🔀', color: '#D97706', label: 'Business Logic' },
  open_redirect:    { icon: '↩️', color: '#D97706', label: 'Open Redirect' },
  csrf:             { icon: '🎭', color: '#D97706', label: 'CSRF' },
  info_disclosure:  { icon: '🔍', color: '#0284C7', label: 'Info Disclosure' },
  forced_browsing:  { icon: '🗺️', color: '#6B7280', label: 'Forced Browsing' },
  anomaly:          { icon: '🧠', color: '#7C3AED', label: 'Anomaly (ML)' },
};
const getMeta = t => ATTACK_META[t] || { icon: '⚠️', color: '#6B7280', label: t?.replace(/_/g,' ') || 'Unknown' };

const INTERVALS = [
  { key: '1D', label: '1D', desc: 'Last 24 hours',  chartLabel: 'Hourly' },
  { key: '1W', label: '1W', desc: 'Last 7 days',    chartLabel: 'Daily' },
  { key: '1M', label: '1M', desc: 'Last 30 days',   chartLabel: 'Weekly' },
  { key: '1Y', label: '1Y', desc: 'Last 12 months', chartLabel: 'Monthly' },
];

// ─── Helpers ──────────────────────────────────────────────────────────────────
function usePoll(fn, ms) {
  useEffect(() => {
    fn();
    const t = setInterval(fn, ms);
    return () => clearInterval(t);
  }, []);
}

// ─── Custom chart tooltip ─────────────────────────────────────────────────────
function ChartTooltip({ active, payload, label }) {
  if (!active || !payload?.length) return null;
  return (
    <div style={{
      background: C.surface, border: `1px solid ${C.border}`,
      borderRadius: 10, padding: '10px 14px', fontSize: 12,
      boxShadow: '0 4px 16px rgba(15,39,68,0.1)',
    }}>
      <div style={{ fontWeight: 700, color: C.textPrimary, marginBottom: 6 }}>{label}</div>
      {payload.map(p => (
        <div key={p.dataKey} style={{ display: 'flex', alignItems: 'center', gap: 6, marginTop: 3 }}>
          <div style={{ width: 8, height: 8, borderRadius: 2, background: p.color }} />
          <span style={{ color: C.textSecondary }}>{p.name}: <strong style={{ color: p.color }}>{p.value?.toLocaleString()}</strong></span>
        </div>
      ))}
    </div>
  );
}

// ─── Confirm Modal ────────────────────────────────────────────────────────────
function ConfirmModal({ title, sub, confirmLabel, onConfirm, onCancel }) {
  return (
    <div style={{
      position: 'fixed', inset: 0, background: 'rgba(15,39,68,0.45)',
      zIndex: 1000, display: 'flex', alignItems: 'center', justifyContent: 'center',
    }} onClick={onCancel}>
      <div style={{
        background: C.surface, borderRadius: 14, padding: 24, width: 320,
        boxShadow: '0 24px 64px rgba(15,39,68,0.2)', border: `1px solid ${C.border}`,
      }} onClick={e => e.stopPropagation()}>
        <h3 style={{ margin: '0 0 8px', fontSize: 15, fontWeight: 700, color: C.textPrimary }}>{title}</h3>
        <p style={{ margin: '0 0 18px', fontSize: 12, color: C.textSecondary, lineHeight: 1.6 }}>{sub}</p>
        <div style={{ display: 'flex', gap: 8 }}>
          <button onClick={onConfirm} style={{
            flex: 1, padding: 8, borderRadius: 8, border: 'none',
            background: C.danger, color: '#fff', fontSize: 12, fontWeight: 700, cursor: 'pointer',
          }}>{confirmLabel}</button>
          <button onClick={onCancel} style={{
            flex: 1, padding: 8, borderRadius: 8,
            border: `1px solid ${C.border}`, background: C.surface,
            color: C.textSecondary, fontSize: 12, cursor: 'pointer',
          }}>Cancel</button>
        </div>
      </div>
    </div>
  );
}

// ─── Blocked IPs Panel ────────────────────────────────────────────────────────
function BlockedIPsPanel({ blockedIPs, onBlock, onUnblock }) {
  const [ip, setIp]         = useState('');
  const [reason, setReason] = useState('');
  const [loading, setLoading] = useState(false);

  const handleBlock = async () => {
    if (!ip.trim()) return;
    setLoading(true);
    await onBlock(ip.trim(), reason.trim() || 'Manual block');
    setIp(''); setReason('');
    setLoading(false);
  };

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
      <div style={{ fontSize: 11, color: C.textMuted, fontWeight: 600, textTransform: 'uppercase', letterSpacing: '.05em', marginBottom: 2 }}>
        Block IP manually
      </div>
      <div style={{ display: 'flex', gap: 6 }}>
        <input
          value={ip}
          onChange={e => setIp(e.target.value)}
          onKeyDown={e => e.key === 'Enter' && handleBlock()}
          placeholder="192.168.x.x"
          style={{
            flex: 1, padding: '6px 10px', borderRadius: 8,
            border: `1px solid ${C.border}`, fontSize: 12,
            color: C.textPrimary, background: C.surface, outline: 'none',
            fontFamily: 'monospace',
          }}
        />
        <button onClick={handleBlock} disabled={loading || !ip.trim()} style={{
          padding: '6px 12px', borderRadius: 8,
          border: `1px solid ${C.danger}40`, background: C.dangerBg,
          color: C.danger, fontSize: 12, fontWeight: 600, cursor: 'pointer',
          opacity: !ip.trim() ? 0.5 : 1,
        }}>🚫 Block</button>
      </div>
      <input
        value={reason}
        onChange={e => setReason(e.target.value)}
        placeholder="Reason (optional)"
        style={{
          width: '100%', padding: '5px 10px', borderRadius: 8,
          border: `1px solid ${C.border}`, fontSize: 11,
          color: C.textPrimary, background: C.surface, outline: 'none', boxSizing: 'border-box',
        }}
      />

      <div>
        <div style={{ fontSize: 11, color: C.textMuted, fontWeight: 600, textTransform: 'uppercase', letterSpacing: '.05em', marginBottom: 5, display: 'flex', justifyContent: 'space-between' }}>
          <span>Blocked IPs</span>
          {blockedIPs.length > 0 && <span style={{ color: C.danger }}>{blockedIPs.length} active</span>}
        </div>
        <div style={{ display: 'flex', flexDirection: 'column', gap: 4, maxHeight: 160, overflowY: 'auto' }}>
          {blockedIPs.length === 0 ? (
            <div style={{ fontSize: 11, color: C.textMuted, padding: '8px 0', textAlign: 'center' }}>No IPs blocked</div>
          ) : blockedIPs.map(b => (
            <div key={b.ip_address} style={{
              display: 'flex', alignItems: 'center', gap: 8,
              background: C.dangerBg, border: `1px solid ${C.danger}25`,
              borderRadius: 8, padding: '6px 10px',
            }}>
              <span style={{ fontSize: 11, fontFamily: 'monospace', color: C.danger, flex: 1, fontWeight: 600 }}>
                {b.ip_address}
              </span>
              <span style={{ fontSize: 10, color: C.textMuted, maxWidth: 80, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                {b.reason}
              </span>
              <button onClick={() => onUnblock(b.ip_address)} style={{
                padding: '2px 8px', borderRadius: 5, fontSize: 10,
                border: `1px solid ${C.danger}40`, background: 'transparent',
                color: C.danger, cursor: 'pointer', whiteSpace: 'nowrap',
              }}>🔓 Unblock</button>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}

// ─── Live Attack Feed ─────────────────────────────────────────────────────────
function LiveAttackFeed({ alerts }) {
  const groups = {};
  alerts.forEach(a => {
    const t = a.suspected_attack_type || 'unknown';
    if (!groups[t]) groups[t] = { type: t, count: 0, ips: new Set(), maxRisk: 'low' };
    groups[t].count++;
    if (a.entity_ip) groups[t].ips.add(a.entity_ip);
    const ro = { critical: 4, high: 3, medium: 2, low: 1 };
    if ((ro[a.risk_level] || 0) > (ro[groups[t].maxRisk] || 0)) groups[t].maxRisk = a.risk_level;
  });
  const sorted = Object.values(groups).sort((a, b) => b.count - a.count);
  const total  = alerts.length;

  if (sorted.length === 0) {
    return <div style={{ textAlign: 'center', padding: '20px 0', color: C.textMuted, fontSize: 12 }}>✅ No recent alerts</div>;
  }

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
      {total >= 20 && (
        <div style={{
          background: C.dangerBg, border: `1px solid ${C.danger}30`,
          borderRadius: 8, padding: '7px 12px',
          display: 'flex', alignItems: 'center', gap: 8,
        }}>
          <span>🚨</span>
          <div style={{ fontSize: 11, color: C.danger, fontWeight: 600 }}>
            Attack surge — {total} alerts detected
          </div>
        </div>
      )}
      {sorted.map(g => {
        const meta = getMeta(g.type);
        const pct  = Math.round((g.count / total) * 100);
        return (
          <div key={g.type} style={{
            display: 'flex', alignItems: 'center', gap: 10,
            padding: '8px 10px', background: C.surfaceAlt,
            borderRadius: 8, border: `1px solid ${C.border}`,
          }}>
            <span style={{
              width: 28, height: 28, borderRadius: 7, flexShrink: 0,
              background: meta.color + '18',
              display: 'flex', alignItems: 'center', justifyContent: 'center', fontSize: 14,
            }}>{meta.icon}</span>
            <div style={{ flex: 1, minWidth: 0 }}>
              <div style={{ fontSize: 12, fontWeight: 600, color: C.textPrimary, textTransform: 'capitalize' }}>
                {g.type.replace(/_/g, ' ')}
              </div>
              <div style={{ marginTop: 3, display: 'flex', alignItems: 'center', gap: 6 }}>
                <div style={{ flex: 1, height: 3, background: C.border, borderRadius: 2 }}>
                  <div style={{ width: `${pct}%`, height: '100%', background: meta.color, borderRadius: 2 }} />
                </div>
                <span style={{ fontSize: 10, color: C.textMuted, minWidth: 28 }}>{pct}%</span>
              </div>
            </div>
            <div style={{ textAlign: 'right', flexShrink: 0 }}>
              <div style={{ fontSize: 15, fontWeight: 800, color: meta.color }}>{g.count}</div>
              <div style={{ fontSize: 10, color: C.textMuted }}>{g.ips.size} IP{g.ips.size > 1 ? 's' : ''}</div>
            </div>
          </div>
        );
      })}
    </div>
  );
}

// ─── Top Attackers ────────────────────────────────────────────────────────────
function TopAttackers({ alerts }) {
  const ipMap = {};
  alerts.forEach(a => {
    const ip = a.entity_ip;
    if (!ip) return;
    if (!ipMap[ip]) ipMap[ip] = { ip, count: 0, types: new Set(), maxRisk: 'low' };
    ipMap[ip].count++;
    ipMap[ip].types.add(a.suspected_attack_type);
    const ro = { critical: 4, high: 3, medium: 2, low: 1 };
    if ((ro[a.risk_level] || 0) > (ro[ipMap[ip].maxRisk] || 0)) ipMap[ip].maxRisk = a.risk_level;
  });
  const top = Object.values(ipMap).sort((a, b) => b.count - a.count).slice(0, 5);

  if (top.length === 0) {
    return <div style={{ textAlign: 'center', padding: '20px 0', color: C.textMuted, fontSize: 12 }}>No attackers yet</div>;
  }

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 5 }}>
      {top.map((item, i) => (
        <div key={item.ip} style={{
          display: 'flex', alignItems: 'center', gap: 8,
          padding: '7px 10px', background: C.surfaceAlt,
          borderRadius: 8, border: `1px solid ${C.border}`,
        }}>
          <span style={{
            width: 20, height: 20, borderRadius: 5, flexShrink: 0,
            background: i === 0 ? C.dangerBg : C.border + '40',
            display: 'flex', alignItems: 'center', justifyContent: 'center',
            fontSize: 10, fontWeight: 800, color: i === 0 ? C.danger : C.textMuted,
          }}>{i + 1}</span>
          <div style={{ flex: 1, minWidth: 0 }}>
            <div style={{ fontFamily: 'monospace', fontSize: 11, fontWeight: 700, color: C.textPrimary }}>
              {item.ip}
            </div>
            <div style={{ fontSize: 10, color: C.textMuted, marginTop: 1 }}>
              {Array.from(item.types).slice(0, 3).map(t => getMeta(t).icon).join(' ')}
              {item.types.size > 1 ? ` · ${item.types.size} types` : ''}
            </div>
          </div>
          <div style={{ display: 'flex', alignItems: 'center', gap: 5 }}>
            <Badge type={item.maxRisk}>{item.maxRisk}</Badge>
            <span style={{
              fontSize: 12, fontWeight: 800, color: C.danger,
              background: C.dangerBg, padding: '2px 7px', borderRadius: 5,
            }}>×{item.count}</span>
          </div>
        </div>
      ))}
    </div>
  );
}

// ─── Main DashboardPage ───────────────────────────────────────────────────────
export default function DashboardPage() {
  const [interval, setIntervalKey] = useState('1D');
  const [stats, setStats]          = useState(null);
  const [traffic, setTraffic]      = useState([]);
  const [attacks, setAttacks]      = useState([]);
  const [recentAlerts, setRecent]  = useState([]);
  const [blockedIPs, setBlocked]   = useState([]);
  const [autoBlock, setAutoBlock]  = useState(false);
  const [loadingTraffic, setLT]    = useState(false);
  const [modal, setModal]          = useState(null);
  const [toast, setToast]          = useState(null);

  const showToast = useCallback((msg, type = 'success') => {
    setToast({ msg, type });
    setTimeout(() => setToast(null), 3000);
  }, []);

  const loadTraffic = useCallback(() => {
    setLT(true);
    api.getTraffic(interval)
      .then(r => { setTraffic(r.data || []); setLT(false); })
      .catch(() => setLT(false));
  }, [interval]);

  const loadStats = useCallback(() => {
    api.getStatsInterval(interval)
      .then(r => setStats(r.data))
      .catch(() => {});
  }, [interval]);

  usePoll(() => api.getAttackTypes().then(r => setAttacks(r.data || [])).catch(() => {}), 15000);
  usePoll(() => api.getAlerts({ ordering: '-created_at', page_size: 100 }).then(r => setRecent(r.data?.results || r.data || [])).catch(() => {}), 5000);
  usePoll(() => api.getBlockedIPs().then(r => setBlocked(r.data || [])).catch(() => {}), 8000);
  usePoll(() => api.getAutoBlockStatus().then(r => setAutoBlock(r.data?.enabled || false)).catch(() => {}), 3000);

  useEffect(() => { loadStats(); loadTraffic(); }, [interval]);

  // ── Actions ───────────────────────────────────────────────────
  const toggleAutoBlock = async () => {
    const newVal = !autoBlock;
    try {
      await api.setAutoBlock(newVal);
      setAutoBlock(newVal);
      showToast(`Auto-block ${newVal ? 'enabled' : 'disabled'}`, newVal ? 'success' : 'info');
    } catch { showToast('Failed to toggle auto-block', 'danger'); }
  };

  const handleBlockIP = async (ip, reason) => {
    try {
      await api.blockIPManual(ip, reason);
      const r = await api.getBlockedIPs();
      setBlocked(r.data || []);
      setStats(s => s ? { ...s, blocked_count: (s.blocked_count || 0) + 1 } : s);
      showToast(`${ip} blocked`);
    } catch { showToast('Failed to block IP', 'danger'); }
  };

  const handleUnblock = async (ip) => {
    try {
      await api.unblockIP(ip);
      setBlocked(prev => prev.filter(b => b.ip_address !== ip));
      setStats(s => s ? { ...s, blocked_count: Math.max(0, (s.blocked_count || 1) - 1) } : s);
      showToast(`${ip} unblocked`, 'info');
    } catch { showToast('Failed to unblock', 'danger'); }
  };

  const handleSystemReset = async () => {
    try {
      await api.systemReset();
      setRecent([]); setBlocked([]);
      setStats(s => s ? { ...s, active_alerts: 0, critical_alerts: 0, blocked_count: 0, open_cases: 0 } : s);
      showToast('System reset complete');
    } catch { showToast('Reset failed', 'danger'); }
    setModal(null);
  };

  const handleDeleteAlerts = async () => {
    try {
      await api.bulkDeleteAlerts('all');
      setRecent([]);
      setStats(s => s ? { ...s, active_alerts: 0, critical_alerts: 0 } : s);
      showToast('All alerts deleted');
    } catch { showToast('Delete failed', 'danger'); }
    setModal(null);
  };

  // ── Derived ───────────────────────────────────────────────────
  const currentIV  = INTERVALS.find(i => i.key === interval);
  const maxRisk    = stats?.max_risk || 'low';
  const riskColor  = { critical: C.danger, high: '#D97706', medium: '#D97706', low: C.success }[maxRisk] || C.textMuted;
  const attackData = attacks.map(a => ({
    name : getMeta(a.attack_type).icon + ' ' + (a.attack_type || '').replace(/_/g, ' '),
    count: a.count,
    color: getMeta(a.attack_type).color,
  }));

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>

      {/* ── Top bar ────────────────────────────────────────────── */}
      <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 8, flexWrap: 'wrap' }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
          <div style={{ display: 'flex', border: `1px solid ${C.border}`, borderRadius: 9, overflow: 'hidden' }}>
            {INTERVALS.map(iv => (
              <button key={iv.key} onClick={() => setIntervalKey(iv.key)} style={{
                padding: '6px 14px', fontSize: 12, fontWeight: 600, cursor: 'pointer',
                border: 'none', borderRight: `1px solid ${C.border}`, transition: 'all 0.15s',
                background: interval === iv.key ? C.accent : C.surface,
                color: interval === iv.key ? '#fff' : C.textMuted,
              }}>{iv.label}</button>
            ))}
          </div>
          <span style={{ fontSize: 11, color: C.textMuted }}>{currentIV?.desc}</span>
          {loadingTraffic && <span style={{ fontSize: 11, color: C.textMuted }}>Updating…</span>}
        </div>

        <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
          <button onClick={toggleAutoBlock} style={{
            display: 'flex', alignItems: 'center', gap: 7,
            padding: '6px 14px', borderRadius: 20, cursor: 'pointer',
            border: `1px solid ${autoBlock ? C.danger + '50' : C.border}`,
            background: autoBlock ? C.dangerBg : C.surface,
            fontSize: 12, fontWeight: 600,
            color: autoBlock ? C.danger : C.textSecondary,
            transition: 'all 0.2s',
          }}>
            <span style={{
              width: 9, height: 9, borderRadius: '50%', flexShrink: 0,
              background: autoBlock ? C.danger : C.border,
              transition: 'background 0.2s',
            }} />
            Auto-block: {autoBlock ? 'ON' : 'OFF'}
          </button>
          <button onClick={() => setModal({
            title: 'Reset system',
            sub: 'Deletes ALL alerts, cases, and blocked IPs. The ML model and request logs are kept.',
            confirmLabel: '🗑️ Reset everything',
            onConfirm: handleSystemReset,
          })} style={{
            display: 'flex', alignItems: 'center', gap: 5,
            padding: '6px 14px', borderRadius: 8, cursor: 'pointer',
            border: `1px solid ${C.warning}40`, background: C.warnBg,
            color: C.warning, fontSize: 12, fontWeight: 600,
          }}>↺ Reset system</button>
        </div>
      </div>

      {/* ── Stat cards ─────────────────────────────────────────── */}
      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(4, 1fr)', gap: 12 }}>
        <StatCard icon="🌐" label="Total Requests"
          value={stats?.total_requests ?? '—'}
          sub="all time" color={C.accent} animate />
        <StatCard icon="🚨" label="Active Alerts"
          value={stats?.active_alerts ?? '—'}
          sub={`${stats?.critical_alerts || 0} critical`} color={C.danger} animate />
        {/* Max Risk card — custom (no avg score) */}
        <div style={{
          background: C.surface, border: `1px solid ${C.border}`,
          borderRadius: 12, padding: '18px 20px',
          display: 'flex', alignItems: 'flex-start', gap: 14,
          boxShadow: '0 1px 4px rgba(15,39,68,0.06)',
        }}>
          <div style={{
            width: 46, height: 46, borderRadius: 12, background: riskColor + '18',
            display: 'flex', alignItems: 'center', justifyContent: 'center', fontSize: 22, flexShrink: 0,
          }}>⚠️</div>
          <div>
            <div style={{ fontSize: 11, color: C.textMuted, fontWeight: 600, textTransform: 'uppercase', letterSpacing: '.06em', marginBottom: 4 }}>Max Risk</div>
            <div style={{ fontSize: 22, fontWeight: 800, color: riskColor, lineHeight: 1, textTransform: 'uppercase' }}>{maxRisk}</div>
            <div style={{ fontSize: 11, color: C.textMuted, marginTop: 4, textTransform: 'capitalize' }}>
              {(stats?.max_attack_type || '').replace(/_/g, ' ') || '—'}
            </div>
          </div>
        </div>
        <StatCard icon="🚫" label="Blocked IPs"
          value={stats?.blocked_count ?? '—'}
          sub={`${stats?.total_entities || 0} entities tracked`} color={C.textMuted} animate />
      </div>

      {/* ── Traffic chart + Attack breakdown ───────────────────── */}
      <div style={{ display: 'grid', gridTemplateColumns: '2fr 1fr', gap: 14 }}>
        <SectionCard title={`Request Traffic — ${currentIV?.chartLabel || 'Hourly'}`}>
          <ResponsiveContainer width="100%" height={220}>
            <AreaChart data={traffic} margin={{ top: 4, right: 4, bottom: 0, left: 0 }}>
              <defs>
                <linearGradient id="gReq" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="5%"  stopColor={C.accent} stopOpacity={0.18} />
                  <stop offset="95%" stopColor={C.accent} stopOpacity={0} />
                </linearGradient>
                <linearGradient id="gAlt" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="5%"  stopColor={C.danger} stopOpacity={0.22} />
                  <stop offset="95%" stopColor={C.danger} stopOpacity={0} />
                </linearGradient>
              </defs>
              <CartesianGrid strokeDasharray="3 3" stroke={C.border} />
              <XAxis dataKey="label" tick={{ fontSize: 10, fill: C.textMuted }} />
              <YAxis tick={{ fontSize: 10, fill: C.textMuted }} width={40} />
              <Tooltip content={<ChartTooltip />} />
              <Legend formatter={v => <span style={{ fontSize: 11, color: C.textMuted }}>{v}</span>} />
              <Area type="monotone" dataKey="requests" name="Requests"
                stroke={C.accent} fill="url(#gReq)" strokeWidth={2} dot={{ r: 3, fill: C.accent }} />
              <Area type="monotone" dataKey="alerts" name="Alerts"
                stroke={C.danger} fill="url(#gAlt)" strokeWidth={2} dot={{ r: 3, fill: C.danger }} />
            </AreaChart>
          </ResponsiveContainer>
        </SectionCard>

        <SectionCard title="Attack Distribution">
          <ResponsiveContainer width="100%" height={220}>
            <BarChart data={attackData} layout="vertical" margin={{ left: 0, right: 8, top: 4, bottom: 0 }}>
              <CartesianGrid strokeDasharray="3 3" stroke={C.border} horizontal={false} />
              <XAxis type="number" tick={{ fontSize: 10, fill: C.textMuted }} />
              <YAxis type="category" dataKey="name" width={130} tick={{ fontSize: 10, fill: C.textMuted }} />
              <Tooltip contentStyle={{ fontSize: 12, borderRadius: 8, border: `1px solid ${C.border}` }} />
              <Bar dataKey="count" radius={[0, 4, 4, 0]}>
                {attackData.map((a, i) => <Cell key={i} fill={a.color} />)}
              </Bar>
            </BarChart>
          </ResponsiveContainer>
        </SectionCard>
      </div>

      {/* ── Live feed + Top attackers + Quick actions ───────────── */}
      <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr 1fr', gap: 14 }}>

        <SectionCard
          title="Live Attack Feed"
          action={<span style={{
            fontSize: 10, fontWeight: 700, color: C.success,
            background: C.succBg, border: `1px solid ${C.success}40`,
            padding: '2px 8px', borderRadius: 10,
            display: 'flex', alignItems: 'center', gap: 4,
          }}>
            <span style={{ width: 6, height: 6, borderRadius: '50%', background: C.success }} /> LIVE
          </span>}
        >
          <div style={{ maxHeight: 260, overflowY: 'auto' }}>
            <LiveAttackFeed alerts={recentAlerts} />
          </div>
        </SectionCard>

        <SectionCard title="Top Attackers">
          <TopAttackers alerts={recentAlerts} />
        </SectionCard>

        <SectionCard title="Quick Actions">
          <div style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
            <BlockedIPsPanel blockedIPs={blockedIPs} onBlock={handleBlockIP} onUnblock={handleUnblock} />
            <div style={{ borderTop: `1px solid ${C.border}`, paddingTop: 12 }}>
              <button onClick={() => setModal({
                title: 'Delete all alerts & cases',
                sub: 'All open alerts and cases will be permanently removed. Entities and request logs are kept.',
                confirmLabel: '🗑️ Delete all',
                onConfirm: handleDeleteAlerts,
              })} style={{
                width: '100%', padding: 9, borderRadius: 8, cursor: 'pointer',
                border: `1px solid ${C.danger}40`, background: C.dangerBg,
                color: C.danger, fontSize: 12, fontWeight: 600,
                display: 'flex', alignItems: 'center', justifyContent: 'center', gap: 5,
              }}>🗑️ Delete all alerts & cases</button>
            </div>
          </div>
        </SectionCard>

      </div>

      {modal && <ConfirmModal {...modal} onCancel={() => setModal(null)} />}

      {toast && (
        <div style={{
          position: 'fixed', top: 20, right: 20, zIndex: 2000,
          background: toast.type === 'danger' ? C.danger : toast.type === 'info' ? C.info : C.success,
          color: '#fff', padding: '12px 18px', borderRadius: 10,
          fontSize: 13, fontWeight: 600, boxShadow: '0 8px 24px rgba(0,0,0,0.15)',
          display: 'flex', alignItems: 'center', gap: 8,
        }}>
          {toast.type === 'danger' ? '⚠️' : toast.type === 'info' ? 'ℹ️' : '✅'} {toast.msg}
        </div>
      )}
    </div>
  );
}