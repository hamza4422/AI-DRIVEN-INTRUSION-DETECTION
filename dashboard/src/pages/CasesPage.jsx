import{useState,useEffect,useCallback}from'react';
import{C}from'../theme';
import{Badge,ScoreBar,Btn,EmptyState,Spinner,SectionCard}from'../components/UI';
import api from'../api';

function usePoll(fn,ms=5000){useEffect(()=>{fn();const t=setInterval(fn,ms);return()=>clearInterval(t);},[]);}

export default function CasesPage({globalSearch}){
  const[cases,setCases]=useState([]);
  const[loading,setLoading]=useState(true);
  const[selected,setSelected]=useState(null);
  const[note,setNote]=useState('');
  const[saving,setSaving]=useState(false);
  const[deleting,setDeleting]=useState(false);
  const[confirmDel,setConfirmDel]=useState(false);

  const load=useCallback(()=>{
    api.getCases().then(r=>{setCases(r.data?.results||r.data||[]);setLoading(false);}).catch(()=>setLoading(false));
  },[]);
  usePoll(load,5000);

  const filtered=cases.filter(c=>{
    const q=(globalSearch||'').toLowerCase();
    return!q||JSON.stringify(c).toLowerCase().includes(q);
  });

  const updateStatus=async(caseId,s)=>{
    setSaving(true);
    await api.updateCase(caseId,{case_status:s}).catch(()=>{});
    setSaving(false);load();
    if(selected?.case_id===caseId)setSelected(p=>({...p,case_status:s}));
  };

  const deleteCase=async(caseId)=>{
    setDeleting(true);
    try{
      await api.deleteCase(caseId);
      setCases(prev=>prev.filter(c=>c.case_id!==caseId));
      setSelected(null);setConfirmDel(false);
    }catch(e){console.error(e);}
    setDeleting(false);
  };

  const submitNote=async()=>{
    if(!note.trim()||!selected)return;
    setSaving(true);
    await api.addCaseNote(selected.case_id,note).catch(()=>{});
    setSaving(false);setNote('');
  };

  return(
    <div style={{display:'flex',gap:16,height:'calc(100vh - 104px)'}}>

      {/* Case cards grid */}
      <div style={{flex:1,overflowY:'auto'}}>
        {loading?<Spinner/>:filtered.length===0?<EmptyState icon="📁" title="No cases found"/>:(
          <div style={{display:'grid',gridTemplateColumns:'repeat(auto-fill,minmax(300px,1fr))',gap:14}}>
            {filtered.map(c=>(
              <div key={c.case_id} onClick={()=>setSelected(selected?.case_id===c.case_id?null:c)}
                style={{background:C.surface,border:`1.5px solid ${selected?.case_id===c.case_id?C.accent:C.border}`,borderRadius:12,padding:18,cursor:'pointer',transition:'all 0.15s',boxShadow:selected?.case_id===c.case_id?`0 0 0 3px ${C.accentBg}`:'0 1px 4px rgba(15,39,68,0.06)'}}
                onMouseEnter={e=>{if(selected?.case_id!==c.case_id)e.currentTarget.style.boxShadow='0 4px 16px rgba(15,39,68,0.1)';}}
                onMouseLeave={e=>{if(selected?.case_id!==c.case_id)e.currentTarget.style.boxShadow='0 1px 4px rgba(15,39,68,0.06)';}}>
                <div style={{display:'flex',justifyContent:'space-between',alignItems:'flex-start',marginBottom:10}}>
                  <div style={{display:'flex',gap:6,flexWrap:'wrap'}}>
                    <Badge type={c.risk_level}>{c.risk_level}</Badge>
                    <Badge type={c.case_status}>{c.case_status}</Badge>
                  </div>
                  <span style={{fontSize:11,color:C.textMuted}}>{c.opened_at?new Date(c.opened_at).toLocaleDateString():'—'}</span>
                </div>
                <div style={{fontSize:14,fontWeight:600,color:C.textPrimary,marginBottom:8,textTransform:'capitalize'}}>{c.incident_type?.replace(/_/g,' ')||'Security Incident'}</div>
                <div style={{display:'flex',gap:14,fontSize:12,color:C.textMuted,flexWrap:'wrap'}}>
                  <span>🖥️ {c.entity_ip||'Unknown'}</span>
                  <span>🚨 {c.alert_count||0} alerts</span>
                  {c.correlation_score!=null&&<span>📊 {Math.round(c.correlation_score*100)}%</span>}
                </div>
                {c.case_summary&&selected?.case_id===c.case_id&&(
                  <div style={{marginTop:12,padding:'10px 12px',background:C.infoBg,borderRadius:8,fontSize:12,color:'#075985',lineHeight:1.6,border:'1px solid #BAE6FD'}}>{c.case_summary}</div>
                )}
              </div>
            ))}
          </div>
        )}
      </div>

      {/* Side panel */}
      {selected&&(
        <div style={{width:330,background:C.surface,border:`1px solid ${C.border}`,borderRadius:12,padding:20,display:'flex',flexDirection:'column',gap:14,overflowY:'auto',boxShadow:'0 1px 4px rgba(15,39,68,0.06)',flexShrink:0}}>
          <div style={{display:'flex',justifyContent:'space-between',alignItems:'flex-start'}}>
            <div>
              <div style={{display:'flex',gap:6,marginBottom:8,flexWrap:'wrap'}}>
                <Badge type={selected.risk_level}>{selected.risk_level}</Badge>
                <Badge type={selected.case_status}>{selected.case_status}</Badge>
              </div>
              <h3 style={{margin:0,fontSize:15,fontWeight:700,color:C.textPrimary,textTransform:'capitalize'}}>{selected.incident_type?.replace(/_/g,' ')||'Security Incident'}</h3>
            </div>
            <button onClick={()=>setSelected(null)} style={{background:'none',border:'none',cursor:'pointer',fontSize:18,color:C.textMuted}}>✕</button>
          </div>

          <div style={{display:'flex',flexDirection:'column',gap:1}}>
            {[['Case ID',selected.case_id?.slice(0,16)+'…'],['Entity IP',selected.entity_ip],['Alerts',selected.alert_count||0],['Correlation Score',selected.correlation_score?`${Math.round(selected.correlation_score*100)}%`:'—'],['Opened At',selected.opened_at?new Date(selected.opened_at).toLocaleString():'—'],['Closed At',selected.closed_at?new Date(selected.closed_at).toLocaleString():'Open']].map(([k,v])=>(
              <div key={k} style={{display:'flex',justifyContent:'space-between',padding:'8px 0',borderBottom:`1px solid ${C.border}`,gap:8}}>
                <span style={{fontSize:12,color:C.textMuted,fontWeight:500,flexShrink:0}}>{k}</span>
                <span style={{fontSize:12,fontWeight:600,color:C.textPrimary,textAlign:'right',wordBreak:'break-all',fontFamily:k==='Case ID'?'monospace':'inherit'}}>{String(v||'—')}</span>
              </div>
            ))}
          </div>

          <div>
            <div style={{fontSize:12,color:C.textMuted,fontWeight:600,marginBottom:6,textTransform:'uppercase',letterSpacing:'0.05em'}}>Change Status</div>
            <div style={{display:'flex',gap:6,flexWrap:'wrap'}}>
              {['open','investigating','closed','escalated'].map(s=>(
                <button key={s} disabled={saving||selected.case_status===s} onClick={()=>updateStatus(selected.case_id,s)}
                  style={{padding:'5px 10px',borderRadius:7,border:`1px solid ${C.border}`,background:selected.case_status===s?C.accentBg:C.surfaceAlt,color:selected.case_status===s?C.accent:C.textSecondary,fontSize:11,fontWeight:500,cursor:saving||selected.case_status===s?'default':'pointer',textTransform:'capitalize'}}>
                  {s}
                </button>
              ))}
            </div>
          </div>

          <div>
            <div style={{fontSize:12,color:C.textMuted,fontWeight:600,marginBottom:6,textTransform:'uppercase',letterSpacing:'0.05em'}}>Add Note</div>
            <textarea value={note} onChange={e=>setNote(e.target.value)} placeholder="Add investigation note…" rows={3}
              style={{width:'100%',padding:'8px 10px',borderRadius:8,border:`1px solid ${C.border}`,fontSize:12,color:C.textPrimary,background:C.surfaceAlt,outline:'none',resize:'vertical',fontFamily:'inherit'}}/>
            <Btn onClick={submitNote} disabled={saving||!note.trim()} size="sm" style={{marginTop:6}}>Save Note</Btn>
          </div>

          {/* Delete Case */}
          <div style={{marginTop:'auto',paddingTop:12,borderTop:`1px solid ${C.border}`}}>
            {!confirmDel?(
              <button onClick={()=>setConfirmDel(true)} style={{width:'100%',padding:'9px',borderRadius:8,border:`1px solid ${C.danger}40`,background:C.dangerBg,color:C.danger,fontSize:12,fontWeight:600,cursor:'pointer'}}>
                🗑️ Delete Case
              </button>
            ):(
              <div style={{background:C.dangerBg,border:`1px solid ${C.danger}40`,borderRadius:10,padding:'12px 14px'}}>
                <div style={{fontSize:12,color:C.danger,fontWeight:600,marginBottom:10}}>⚠️ Permanently delete this case?</div>
                <div style={{display:'flex',gap:8}}>
                  <button onClick={()=>deleteCase(selected.case_id)} disabled={deleting} style={{flex:1,padding:'7px',borderRadius:7,border:'none',background:C.danger,color:'#fff',fontSize:12,fontWeight:700,cursor:deleting?'default':'pointer'}}>
                    {deleting?'Deleting…':'Yes, Delete'}
                  </button>
                  <button onClick={()=>setConfirmDel(false)} style={{flex:1,padding:'7px',borderRadius:7,border:`1px solid ${C.border}`,background:C.surface,color:C.textSecondary,fontSize:12,fontWeight:500,cursor:'pointer'}}>
                    Cancel
                  </button>
                </div>
              </div>
            )}
          </div>

          {selected.timeline_notes&&(
            <div style={{background:C.surfaceAlt,borderRadius:8,padding:'10px 12px',fontSize:12,color:C.textSecondary,lineHeight:1.6,border:`1px solid ${C.border}`}}>
              <div style={{fontWeight:600,marginBottom:4,color:C.textPrimary}}>Notes</div>
              {selected.timeline_notes}
            </div>
          )}
        </div>
      )}
    </div>
  );
}