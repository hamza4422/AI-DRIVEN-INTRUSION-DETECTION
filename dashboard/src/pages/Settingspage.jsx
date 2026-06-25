import { useState, useEffect, useRef } from 'react';
import { C } from '../theme';
import { Btn, Input, Toggle, SectionCard, Spinner } from '../components/UI';
import api from '../api';

export default function SettingsPage() {
  const [ml, setMl]                       = useState(null);
  const [threshold, setThreshold]         = useState('');
  const [epochs, setEpochs]               = useState(100);
  const [training, setTraining]           = useState(false);
  const [trainLog, setTrainLog]           = useState([]);
  const [contamMax, setContamMax]         = useState(20);
  const [autoBlock, setAutoBlock]         = useState(false);
  const [autoBlockScore, setAutoBlockScore] = useState(0.9);
  const [blockedIPs, setBlockedIPs]       = useState([]);
  const [newIP, setNewIP]                 = useState('');
  const [newIPNote, setNewIPNote]         = useState('');
  const [msg, setMsg]                     = useState(null);
  const [saving, setSaving]               = useState(false);
  const [targetUrl, setTargetUrl]         = useState('');
  const [proxyUrl, setProxyUrl]           = useState('');
  const [targetInput, setTargetInput]     = useState('');
  const [testingTarget, setTestingTarget] = useState(false);
  const [testResult, setTestResult]       = useState(null);
  const logRef  = useRef(null);
  const pollRef = useRef(null);

  const showMsg = (text, type = 'success') => {
    setMsg({ text, type });
    setTimeout(() => setMsg(null), 4000);
  };

  // ── Load ML status ────────────────────────────────────────────
  const loadML = () => {
    api.getMLStatus()
      .then(r => { setMl(r.data); setThreshold(r.data.threshold?.toFixed(6) || ''); })
      .catch(() => {});
  };

  // ── Load auto-block from API ──────────────────────────────────
  const loadAutoBlock = () => {
    api.getAutoBlockStatus()
      .then(r => setAutoBlock(r.data?.enabled || false))
      .catch(() => {});
  };

  // ── Load blocked IPs from API ─────────────────────────────────
  const loadBlockedIPs = () => {
    api.getBlockedIPs()
      .then(r => setBlockedIPs(r.data || []))
      .catch(() => {});
  };

  // ── Load proxy config ─────────────────────────────────────────
  const loadProxyConfig = () => {
    api.getProxyConfig()
      .then(r => {
        const cleanTarget = (r.data.target_url || '').trim().replace(/\/+$/, '');
        setTargetUrl(cleanTarget);
        setProxyUrl(r.data.proxy_url || '');
        setTargetInput(cleanTarget);
      })
      .catch(() => {});
  };

  useEffect(() => {
    loadML();
    loadAutoBlock();
    loadBlockedIPs();
    loadProxyConfig();
    const t1 = setInterval(loadML, 10000);
    const t2 = setInterval(loadAutoBlock, 3000);
    return () => { clearInterval(t1); clearInterval(t2); };
  }, []);

  useEffect(() => {
    if (logRef.current) logRef.current.scrollTop = logRef.current.scrollHeight;
  }, [trainLog]);

  // ── Poll training ─────────────────────────────────────────────
  const startPolling = () => {
    clearInterval(pollRef.current);
    pollRef.current = setInterval(async () => {
      try {
        const r = await api.getTrainStatus();
        const d = r.data;
        setTrainLog(d.log || []);
        if (!d.running) {
          clearInterval(pollRef.current);
          setTraining(false);
          if (d.result?.success) {
            setThreshold(d.result.threshold?.toFixed(6) || '');
            loadML();
            showMsg('Training complete! Model updated.');
          } else if (d.result) {
            showMsg(d.result.error || 'Training failed', 'error');
          }
        }
      } catch {}
    }, 1500);
  };

  const startTraining = async () => {
    setTraining(true);
    setTrainLog(['[INFO] Sending request to training engine…']);
    try {
      await api.trainModel({ epochs });
      startPolling();
    } catch {
      setTrainLog(['[ERROR] Failed to start training — check Django server']);
      setTraining(false);
    }
  };

  useEffect(() => () => clearInterval(pollRef.current), []);

  // ── Save threshold ────────────────────────────────────────────
  const saveThreshold = async () => {
    const t = parseFloat(threshold);
    if (isNaN(t) || t <= 0 || t >= 1) { showMsg('Invalid threshold — must be between 0 and 1', 'error'); return; }
    setSaving(true);
    try {
      await api.setThreshold(t);
      showMsg('Threshold saved successfully');
      loadML();
    } catch { showMsg('Failed to save threshold', 'error'); }
    setSaving(false);
  };

  // ── Auto-block toggle → API ───────────────────────────────────
  const handleAutoBlockToggle = async (val) => {
    setAutoBlock(val);
    try {
      await api.setAutoBlock(val);
      showMsg(`Auto-block ${val ? 'enabled' : 'disabled'}`);
    } catch {
      showMsg('Failed to update auto-block', 'error');
      setAutoBlock(!val);
    }
  };

  // ── IP Blocklist → API ────────────────────────────────────────
  const addIP = async () => {
    if (!newIP.trim()) return;
    if (blockedIPs.find(x => x.ip_address === newIP.trim())) { showMsg('IP already blocked', 'error'); return; }
    try {
      await api.blockIPManual(newIP.trim(), newIPNote.trim() || 'Manual block');
      setNewIP(''); setNewIPNote('');
      loadBlockedIPs();
      showMsg(`${newIP.trim()} added to blocklist`);
    } catch { showMsg('Failed to block IP', 'error'); }
  };

  const removeIP = async (ip) => {
    try {
      await api.unblockIP(ip);
      setBlockedIPs(p => p.filter(x => x.ip_address !== ip));
      showMsg(`${ip} unblocked`);
    } catch { showMsg('Failed to unblock IP', 'error'); }
  };

  // ── Proxy config ──────────────────────────────────────────────
  const saveProxyConfig = async () => {
    const clean = targetInput.trim().replace(/\/+$/, '');
    if (!clean) return;
    try {
      await api.setProxyConfig(clean);
      setTargetUrl(clean);
      setTargetInput(clean);
      showMsg('Target URL updated successfully');
    } catch { showMsg('Failed to update target URL', 'error'); }
  };

  const testTargetConnection = async () => {
    setTestingTarget(true);
    setTestResult(null);
    try {
      const r = await api.testProxyTarget(targetInput.trim());
      if (r.data.reachable) {
        setTestResult({ ok: true, msg: `Connected — ${r.data.status}` });
      } else {
        setTestResult({ ok: false, msg: r.data.error || 'Cannot reach target' });
      }
    } catch {
      setTestResult({ ok: false, msg: 'Cannot reach target — check IP and VM status' });
    }
    setTestingTarget(false);
  };

  const resetProxyConfig = async () => {
    try {
      await api.resetProxyConfig();
      loadProxyConfig();
      showMsg('Reset to default target URL');
    } catch { showMsg('Reset failed', 'error'); }
  };

  const row = (k, v, mono = false) => (
    <div style={{ display: 'flex', justifyContent: 'space-between', padding: '9px 0', borderBottom: `1px solid ${C.border}`, gap: 8 }}>
      <span style={{ fontSize: 13, color: C.textMuted }}>{k}</span>
      <span style={{ fontSize: 13, fontWeight: 600, color: C.textPrimary, fontFamily: mono ? 'monospace' : 'inherit' }}>{v ?? '—'}</span>
    </div>
  );

  return (
    <div style={{ maxWidth: 960, display: 'flex', flexDirection: 'column', gap: 16 }}>

      {msg && (
        <div style={{ padding: '11px 16px', borderRadius: 10, background: msg.type === 'success' ? C.succBg : C.dangerBg, color: msg.type === 'success' ? C.success : C.danger, fontSize: 13, fontWeight: 600, border: `1px solid ${msg.type === 'success' ? '#86EFAC' : '#FCA5A5'}` }}>
          {msg.type === 'success' ? '✅' : '❌'} {msg.text}
        </div>
      )}

      {/* ML Status + Threshold */}
      <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 16 }}>
        <SectionCard title="🧠 ML Model Status">
          {!ml ? <Spinner /> : <>
            {row('Status', ml.is_trained ? '✅ Trained' : '❌ Not Trained')}
            {row('Version', ml.model_version, true)}
            {row('Threshold', ml.threshold?.toFixed(6), true)}
            {row('Device', ml.device)}
            {row('Parameters', ml.parameters?.toLocaleString())}
          </>}
        </SectionCard>

        <SectionCard title="🎯 Threshold Control">
          <div style={{ marginBottom: 14 }}>
            <div style={{ fontSize: 12, color: C.textMuted, fontWeight: 600, textTransform: 'uppercase', letterSpacing: '0.05em', marginBottom: 6 }}>Anomaly Threshold</div>
            <div style={{ display: 'flex', gap: 8 }}>
              <input
                type="number" value={threshold} onChange={e => setThreshold(e.target.value)}
                step="0.0001" min="0.0001" max="0.9999"
                style={{ flex: 1, padding: '8px 12px', borderRadius: 8, border: `1px solid ${C.border}`, fontSize: 13, color: C.textPrimary, background: C.surface, outline: 'none' }}
              />
              <Btn onClick={saveThreshold} disabled={saving}>Save</Btn>
            </div>
            <div style={{ fontSize: 11, color: C.textMuted, marginTop: 6 }}>Lower = more sensitive · Higher = fewer false positives</div>
          </div>
          <div>
            <div style={{ fontSize: 12, color: C.textMuted, fontWeight: 600, marginBottom: 6, textTransform: 'uppercase', letterSpacing: '0.05em' }}>Max Contamination: {contamMax}%</div>
            <input type="range" min={5} max={40} value={contamMax} onChange={e => setContamMax(Number(e.target.value))} style={{ width: '100%' }} />
            <div style={{ fontSize: 11, color: C.textMuted, marginTop: 4 }}>Training data with more than this % of attacks will trigger a warning</div>
          </div>
        </SectionCard>
      </div>

      {/* Training */}
      <SectionCard title="⚡ Model Training">
        <div style={{ display: 'flex', gap: 16, alignItems: 'flex-end', marginBottom: 16, flexWrap: 'wrap' }}>
          <div style={{ flex: 1, minWidth: 200 }}>
            <div style={{ fontSize: 12, color: C.textMuted, fontWeight: 600, marginBottom: 6, textTransform: 'uppercase', letterSpacing: '0.05em' }}>Epochs: {epochs}</div>
            <input type="range" min={50} max={300} step={10} value={epochs} onChange={e => setEpochs(Number(e.target.value))} disabled={training} style={{ width: '100%' }} />
          </div>
          <Btn onClick={startTraining} disabled={training} variant={training ? 'ghost' : 'success'} size="lg">
            {training ? '⏳ Training in progress…' : '🚀 Start Training'}
          </Btn>
        </div>
        {trainLog.length > 0 && (
          <div ref={logRef} style={{ background: '#0F172A', borderRadius: 10, padding: 16, fontFamily: 'monospace', fontSize: 12, maxHeight: 200, overflowY: 'auto', lineHeight: 1.8, border: `1px solid ${C.border}` }}>
            {trainLog.map((l, i) => (
              <div key={i} style={{ color: l.includes('ERROR') ? '#F87171' : l.includes('SUCCESS') || l.includes('RESULT') ? '#86EFAC' : l.includes('INFO') ? '#93C5FD' : '#94A3B8' }}>
                {l}
              </div>
            ))}
            {training && <div style={{ color: '#F59E0B' }}>▌ Running…</div>}
          </div>
        )}
      </SectionCard>

      {/* Auto-block + IP Blocklist */}
      <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 16 }}>
        <SectionCard title="🤖 Auto-Block Settings">
          <div style={{ marginBottom: 16 }}>
            <Toggle value={autoBlock} onChange={handleAutoBlockToggle} label="Enable automatic IP blocking" />
            <div style={{ fontSize: 11, color: C.textMuted, marginTop: 6, marginLeft: 54 }}>Block IPs automatically when anomaly score exceeds threshold</div>
          </div>
          <div style={{ opacity: autoBlock ? 1 : 0.4, transition: 'opacity 0.2s' }}>
            <div style={{ fontSize: 12, color: C.textMuted, fontWeight: 600, marginBottom: 6, textTransform: 'uppercase', letterSpacing: '0.05em' }}>Auto-block threshold: {Math.round(autoBlockScore * 100)}%</div>
            <input type="range" min={0.5} max={1} step={0.05} value={autoBlockScore} onChange={e => setAutoBlockScore(Number(e.target.value))} disabled={!autoBlock} style={{ width: '100%' }} />
          </div>
        </SectionCard>

        <SectionCard title="🚫 IP Blocklist">
          <div style={{ display: 'flex', flexDirection: 'column', gap: 8, marginBottom: 12 }}>
            <input
              placeholder="IP address e.g. 192.168.1.100"
              value={newIP} onChange={e => setNewIP(e.target.value)}
              onKeyDown={e => e.key === 'Enter' && addIP()}
              style={{ padding: '8px 12px', borderRadius: 8, border: `1px solid ${C.border}`, fontSize: 13, outline: 'none', color: C.textPrimary, background: C.surface }}
            />
            <input
              placeholder="Reason (optional)"
              value={newIPNote} onChange={e => setNewIPNote(e.target.value)}
              style={{ padding: '8px 12px', borderRadius: 8, border: `1px solid ${C.border}`, fontSize: 13, outline: 'none', color: C.textPrimary, background: C.surface }}
            />
            <Btn onClick={addIP} variant="danger" size="sm">Add to Blocklist</Btn>
          </div>
          <div style={{ maxHeight: 160, overflowY: 'auto', display: 'flex', flexDirection: 'column', gap: 6 }}>
            {blockedIPs.length === 0 ? (
              <div style={{ fontSize: 12, color: C.textMuted, textAlign: 'center', padding: '16px 0' }}>No IPs blocked manually</div>
            ) : blockedIPs.map(b => (
              <div key={b.ip_address} style={{ display: 'flex', alignItems: 'flex-start', gap: 8, padding: '8px 10px', background: C.dangerBg, borderRadius: 8, border: '1px solid #FCA5A5' }}>
                <div style={{ flex: 1, minWidth: 0 }}>
                  <div style={{ fontFamily: 'monospace', fontSize: 12, fontWeight: 700, color: C.danger }}>{b.ip_address}</div>
                  {b.reason && <div style={{ fontSize: 11, color: '#9B1C1C', marginTop: 1 }}>{b.reason}</div>}
                  <div style={{ fontSize: 10, color: '#FCA5A5', marginTop: 1 }}>{b.blocked_at ? new Date(b.blocked_at).toLocaleString() : ''}</div>
                </div>
                <button onClick={() => removeIP(b.ip_address)} style={{ background: 'none', border: 'none', cursor: 'pointer', color: C.danger, fontSize: 16 }}>✕</button>
              </div>
            ))}
          </div>
        </SectionCard>
      </div>

      {/* Proxy Target */}
      <SectionCard title="🎯 Proxy Target — Change Protected Site">
        <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>

          <div style={{ background: C.surfaceAlt, borderRadius: 10, padding: '10px 14px', fontSize: 12, display: 'flex', flexDirection: 'column', gap: 6 }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
              <span style={{ color: C.textMuted, fontWeight: 600, textTransform: 'uppercase', fontSize: 11 }}>Active Target</span>
              <span style={{ fontFamily: 'monospace', color: C.accent, fontWeight: 700 }}>{targetUrl || '—'}</span>
            </div>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
              <span style={{ color: C.textMuted, fontWeight: 600, textTransform: 'uppercase', fontSize: 11 }}>Proxy URL</span>
              <span style={{ fontFamily: 'monospace', color: C.textSecondary, fontSize: 11 }}>{proxyUrl || '—'}</span>
            </div>
          </div>

          <div>
            <div style={{ fontSize: 12, color: C.textMuted, fontWeight: 600, textTransform: 'uppercase', letterSpacing: '.05em', marginBottom: 6 }}>New Target URL</div>
            <input
              value={targetInput}
              onChange={e => { setTargetInput(e.target.value); setTestResult(null); }}
              onKeyDown={e => e.key === 'Enter' && saveProxyConfig()}
              placeholder="http://192.168.x.x"
              style={{ width: '100%', padding: '8px 12px', borderRadius: 9, border: `1px solid ${C.border}`, fontSize: 13, fontFamily: 'monospace', color: C.textPrimary, background: C.surface, outline: 'none', boxSizing: 'border-box' }}
            />
            <div style={{ fontSize: 11, color: C.textMuted, marginTop: 4 }}>IP of the target site VM — no trailing slash. Change takes effect immediately.</div>
          </div>

          {testResult && (
            <div style={{ padding: '8px 12px', borderRadius: 8, fontSize: 12, fontWeight: 500, background: testResult.ok ? C.succBg : C.dangerBg, color: testResult.ok ? C.success : C.danger, border: `1px solid ${testResult.ok ? C.success : C.danger}30` }}>
              {testResult.ok ? '✅' : '❌'} {testResult.msg}
            </div>
          )}

          <div style={{ display: 'flex', gap: 8 }}>
            <button onClick={testTargetConnection} disabled={testingTarget || !targetInput.trim()} style={{ flex: 1, padding: '8px', borderRadius: 9, cursor: 'pointer', border: `1px solid ${C.border}`, background: C.surfaceAlt, color: C.textSecondary, fontSize: 12, fontWeight: 600, opacity: !targetInput.trim() ? 0.5 : 1 }}>
              {testingTarget ? '⏳ Testing…' : '🔌 Test Connection'}
            </button>
            <button onClick={saveProxyConfig} disabled={!targetInput.trim() || targetInput.trim().replace(/\/+$/, '') === targetUrl} style={{ flex: 1, padding: '8px', borderRadius: 9, cursor: 'pointer', border: `1px solid ${C.accent}40`, background: C.accentBg, color: C.accent, fontSize: 12, fontWeight: 700, opacity: (!targetInput.trim() || targetInput === targetUrl) ? 0.5 : 1 }}>
              💾 Save Target
            </button>
          </div>

          <button onClick={resetProxyConfig} style={{ width: '100%', padding: '6px', borderRadius: 8, border: `1px solid ${C.border}`, background: 'transparent', color: C.textMuted, fontSize: 11, cursor: 'pointer' }}>
            ↺ Reset to default
          </button>
        </div>
      </SectionCard>

      {/* Export */}
      <SectionCard title="📤 Export Reports">
        <div style={{ display: 'flex', gap: 12, alignItems: 'center', flexWrap: 'wrap' }}>
          <Btn onClick={() => window.open(api.exportCSV(), '_blank')} variant="outline">📊 Export Alerts CSV</Btn>
          <span style={{ fontSize: 12, color: C.textMuted }}>Downloads all alerts as a CSV file</span>
        </div>
      </SectionCard>

    </div>
  );
}