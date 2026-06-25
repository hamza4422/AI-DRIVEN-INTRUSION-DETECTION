import{useState,useEffect}from'react';
import{C}from'../theme';
import{Badge,EmptyState,Spinner}from'../components/UI';
import api from'../api';

function usePoll(fn,ms=3000){useEffect(()=>{fn();const t=setInterval(fn,ms);return()=>clearInterval(t);},[]);}

export default function ActivityPage({globalSearch}){
  const[logs,setLogs]=useState([]);
  const[loading,setLoading]=useState(true);
  const[filter,setFilter]=useState('all');

  usePoll(()=>{
    api.getActivity().then(r=>{setLogs(r.data?.results||r.data||[]);setLoading(false);}).catch(()=>setLoading(false));
  },3000);

  const types=['all','alert_created','case_opened','entity_blocked','model_trained','status_changed'];
  const filtered=logs.filter(l=>{
    if(filter!=='all'&&l.action_type!==filter)return false;
    const q=(globalSearch||'').toLowerCase();
    return!q||JSON.stringify(l).toLowerCase().includes(q);
  });

  const typeIcon={alert_created:'🚨',case_opened:'📁',entity_blocked:'🚫',model_trained:'🧠',status_changed:'🔄'};
  const typeColor={alert_created:C.danger,case_opened:C.warning,entity_blocked:C.danger,model_trained:C.success,status_changed:C.accent};

  return(
    <div style={{display:'flex',flexDirection:'column',gap:14}}>
      {/* Filter pills */}
      <div style={{display:'flex',gap:8,flexWrap:'wrap'}}>
        {types.map(t=>(
          <button key={t} onClick={()=>setFilter(t)}
            style={{padding:'6px 14px',borderRadius:20,border:`1px solid ${filter===t?C.accent:C.border}`,background:filter===t?C.accentBg:C.surface,color:filter===t?C.accent:C.textMuted,fontSize:12,fontWeight:500,cursor:'pointer',textTransform:'capitalize',transition:'all 0.15s'}}>
            {t.replace(/_/g,' ')}
          </button>
        ))}
        <span style={{marginLeft:'auto',fontSize:12,color:C.textMuted,alignSelf:'center'}}>{filtered.length} events</span>
      </div>

      {/* Log */}
      <div style={{background:C.surface,border:`1px solid ${C.border}`,borderRadius:12,overflow:'hidden',boxShadow:'0 1px 4px rgba(15,39,68,0.06)'}}>
        {loading?<Spinner/>:filtered.length===0?<EmptyState icon="📋" title="No activity yet" sub="Actions will appear here in real-time"/>:(
          <div style={{display:'flex',flexDirection:'column'}}>
            {filtered.map((l,i)=>(
              <div key={l.id||i} style={{display:'flex',alignItems:'flex-start',gap:14,padding:'14px 18px',borderBottom:`1px solid ${C.border}`,transition:'background 0.1s'}}
                onMouseEnter={e=>e.currentTarget.style.background=C.surfaceAlt}
                onMouseLeave={e=>e.currentTarget.style.background='transparent'}>
                {/* Icon */}
                <div style={{width:36,height:36,borderRadius:10,background:`${typeColor[l.action_type]||C.accent}15`,display:'flex',alignItems:'center',justifyContent:'center',fontSize:18,flexShrink:0}}>
                  {typeIcon[l.action_type]||'📌'}
                </div>
                {/* Content */}
                <div style={{flex:1,minWidth:0}}>
                  <div style={{display:'flex',alignItems:'center',gap:8,marginBottom:3,flexWrap:'wrap'}}>
                    <span style={{fontSize:13,fontWeight:600,color:C.textPrimary,textTransform:'capitalize'}}>{(l.action_type||'').replace(/_/g,' ')}</span>
                    {l.risk_level&&<Badge type={l.risk_level}>{l.risk_level}</Badge>}
                    {l.entity_ip&&<span style={{fontFamily:'monospace',fontSize:11,color:C.textMuted,background:C.surfaceAlt,padding:'1px 6px',borderRadius:4,border:`1px solid ${C.border}`}}>{l.entity_ip}</span>}
                  </div>
                  <div style={{fontSize:12,color:C.textSecondary,lineHeight:1.5}}>{l.description||l.message||'—'}</div>
                </div>
                {/* Time */}
                <div style={{fontSize:11,color:C.textMuted,flexShrink:0,textAlign:'right'}}>
                  {l.created_at?new Date(l.created_at).toLocaleTimeString('en-US',{hour:'2-digit',minute:'2-digit',second:'2-digit'}):'—'}
                  <div style={{fontSize:10}}>{l.created_at?new Date(l.created_at).toLocaleDateString():'—'}</div>
                </div>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}