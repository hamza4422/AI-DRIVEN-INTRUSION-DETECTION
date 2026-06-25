import{useState,useEffect,useCallback}from'react';
import{LineChart,Line,XAxis,YAxis,CartesianGrid,Tooltip,ResponsiveContainer}from'recharts';
import{C}from'../theme';
import{Badge,Btn,Input,Select,EmptyState,Spinner,SectionCard}from'../components/UI';
import api from'../api';

function usePoll(fn,ms=5000){useEffect(()=>{fn();const t=setInterval(fn,ms);return()=>clearInterval(t);},[]);}

const TYPE_OPTS=[{value:'all',label:'All Types'},{value:'human',label:'Human'},{value:'bot',label:'Bot'},{value:'scanner',label:'Scanner'},{value:'unknown',label:'Unknown'}];

export default function EntitiesPage({globalSearch}){
  const[entities,setEntities]=useState([]);
  const[loading,setLoading]=useState(true);
  const[selected,setSelected]=useState(null);
  const[detail,setDetail]=useState(null);
  const[typeF,setTypeF]=useState('all');
  const[search,setSearch]=useState('');
  const[blocking,setBlocking]=useState(false);

  const load=useCallback(()=>{
    api.getEntities({}).then(r=>{setEntities(r.data?.results||r.data||[]);setLoading(false);}).catch(()=>setLoading(false));
  },[]);
  usePoll(load,5000);

  const loadDetail=useCallback((id)=>{
    api.getEntity(id).then(r=>setDetail(r.data)).catch(()=>{});
  },[]);

  const selectEntity=useCallback((e)=>{setSelected(e);loadDetail(e.entity_id);},[loadDetail]);

  const blockToggle=async(e)=>{
    setBlocking(true);
    const fn=e.is_blocked?api.unblockEntity:api.blockEntity;
    await fn(e.entity_id).catch(()=>{});
    setBlocking(false);load();
    if(selected?.entity_id===e.entity_id)setSelected(p=>({...p,is_blocked:!p.is_blocked}));
  };

  const filtered=entities.filter(e=>{
    const q=(globalSearch||search).toLowerCase();
    return!q||JSON.stringify(e).toLowerCase().includes(q);
  });

  const typeColor={human:C.success,bot:C.warning,scanner:C.danger,unknown:C.textMuted};

  return(
    <div style={{display:'flex',gap:16,height:'calc(100vh - 104px)'}}>

      {/* Table */}
      <div style={{flex:1,display:'flex',flexDirection:'column',gap:12,minWidth:0}}>
        <div style={{background:C.surface,border:`1px solid ${C.border}`,borderRadius:12,padding:'12px 16px',display:'flex',gap:10,alignItems:'center',flexWrap:'wrap',boxShadow:'0 1px 4px rgba(15,39,68,0.06)'}}>
          <Input placeholder="Search IPs…" value={search} onChange={setSearch} style={{width:200}}/>
          <Select value={typeF} onChange={setTypeF} options={TYPE_OPTS}/>
          <span style={{fontSize:12,color:C.textMuted,marginLeft:'auto'}}>{filtered.length} entities</span>
        </div>

        <div style={{background:C.surface,border:`1px solid ${C.border}`,borderRadius:12,overflow:'auto',flex:1,boxShadow:'0 1px 4px rgba(15,39,68,0.06)'}}>
          {loading?<Spinner/>:filtered.length===0?<EmptyState icon="🖥️" title="No entities found"/>:(
            <table style={{width:'100%',borderCollapse:'collapse',fontSize:13}}>
              <thead style={{position:'sticky',top:0,zIndex:1}}>
                <tr>{['IP Address','Type','Requests','Alerts','Confidence','Last Seen','Action'].map(h=><th key={h} style={{padding:'10px 14px',fontSize:11,fontWeight:600,color:C.textMuted,textAlign:'left',textTransform:'uppercase',letterSpacing:'0.06em',background:C.surfaceAlt,borderBottom:`1px solid ${C.border}`}}>{h}</th>)}</tr>
              </thead>
              <tbody>
                {filtered.map(e=>(
                  <tr key={e.entity_id} onClick={()=>selectEntity(e)}
                    style={{cursor:'pointer',background:selected?.entity_id===e.entity_id?C.accentBg:'transparent',borderBottom:`1px solid ${C.border}`,transition:'background 0.1s'}}
                    onMouseEnter={ev=>{if(selected?.entity_id!==e.entity_id)ev.currentTarget.style.background=C.surfaceAlt;}}
                    onMouseLeave={ev=>{if(selected?.entity_id!==e.entity_id)ev.currentTarget.style.background='transparent';}}>
                    <td style={{padding:'10px 14px'}}>
                      <div style={{display:'flex',alignItems:'center',gap:8}}>
                        {e.is_blocked&&<span title="Blocked" style={{fontSize:14}}>🚫</span>}
                        <span style={{fontFamily:'monospace',fontSize:13,fontWeight:600,color:C.textPrimary}}>{e.primary_ip}</span>
                      </div>
                    </td>
                    <td style={{padding:'10px 14px'}}><Badge type={e.entity_type}>{e.entity_type}</Badge></td>
                    <td style={{padding:'10px 14px',color:C.textSecondary}}>{(e.request_count||0).toLocaleString()}</td>
                    <td style={{padding:'10px 14px'}}>
                      <span style={{color:(e.alert_count||0)>0?C.danger:C.textMuted,fontWeight:(e.alert_count||0)>0?700:400}}>{e.alert_count||0}</span>
                    </td>
                    <td style={{padding:'10px 14px',fontSize:12,color:C.textMuted}}>{e.entity_confidence!=null?`${Math.round(e.entity_confidence*100)}%`:'—'}</td>
                    <td style={{padding:'10px 14px',fontSize:11,color:C.textMuted}}>{e.last_seen?new Date(e.last_seen).toLocaleString():'—'}</td>
                    <td style={{padding:'10px 14px'}} onClick={ev=>ev.stopPropagation()}>
                      <button onClick={()=>blockToggle(e)} disabled={blocking}
                        style={{padding:'4px 12px',borderRadius:7,border:`1px solid ${e.is_blocked?C.success:C.danger}`,background:e.is_blocked?C.succBg:C.dangerBg,color:e.is_blocked?C.success:C.danger,fontSize:11,fontWeight:600,cursor:blocking?'default':'pointer'}}>
                        {e.is_blocked?'Unblock':'Block'}
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      </div>

      {/* Side panel */}
      {selected&&(
        <div style={{width:340,background:C.surface,border:`1px solid ${C.border}`,borderRadius:12,padding:20,display:'flex',flexDirection:'column',gap:16,overflowY:'auto',boxShadow:'0 1px 4px rgba(15,39,68,0.06)',flexShrink:0}}>
          <div style={{display:'flex',justifyContent:'space-between',alignItems:'center'}}>
            <h3 style={{margin:0,fontSize:15,fontWeight:700,color:C.textPrimary}}>Entity Detail</h3>
            <button onClick={()=>{setSelected(null);setDetail(null);}} style={{background:'none',border:'none',cursor:'pointer',fontSize:18,color:C.textMuted}}>✕</button>
          </div>

          {/* IP */}
          <div style={{fontFamily:'monospace',fontSize:17,fontWeight:800,color:C.textPrimary,padding:'12px 14px',background:C.surfaceAlt,borderRadius:10,border:`1px solid ${C.border}`,display:'flex',alignItems:'center',gap:10}}>
            {selected.is_blocked&&<span>🚫</span>}
            {selected.primary_ip}
          </div>

          <div style={{display:'flex',gap:8}}>
            <Badge type={selected.entity_type}>{selected.entity_type}</Badge>
            {selected.is_blocked&&<Badge type="open">Blocked</Badge>}
          </div>

          {/* Stats */}
          <div style={{display:'grid',gridTemplateColumns:'1fr 1fr',gap:8}}>
            {[['Requests',(selected.request_count||0).toLocaleString()],['Alerts',selected.alert_count||0],['Confidence',selected.entity_confidence?`${Math.round(selected.entity_confidence*100)}%`:'—'],['First Seen',selected.first_seen?new Date(selected.first_seen).toLocaleDateString():'—']].map(([k,v])=>(
              <div key={k} style={{background:C.surfaceAlt,borderRadius:8,padding:'10px 12px',border:`1px solid ${C.border}`}}>
                <div style={{fontSize:10,color:C.textMuted,fontWeight:600,textTransform:'uppercase',letterSpacing:'0.06em',marginBottom:3}}>{k}</div>
                <div style={{fontSize:16,fontWeight:700,color:C.textPrimary}}>{String(v)}</div>
              </div>
            ))}
          </div>

          {/* Activity chart placeholder */}
          {detail?.hourly_activity&&detail.hourly_activity.length>0&&(
            <div>
              <div style={{fontSize:12,fontWeight:600,color:C.textPrimary,marginBottom:8}}>Request Activity</div>
              <ResponsiveContainer width="100%" height={100}>
                <LineChart data={detail.hourly_activity}>
                  <XAxis dataKey="hour" hide/>
                  <YAxis hide/>
                  <Tooltip contentStyle={{fontSize:11,borderRadius:8}}/>
                  <Line type="monotone" dataKey="count" stroke={C.accent} strokeWidth={2} dot={false}/>
                </LineChart>
              </ResponsiveContainer>
            </div>
          )}

          {/* Details */}
          <div style={{display:'flex',flexDirection:'column',gap:1}}>
            {[['Last Seen',selected.last_seen?new Date(selected.last_seen).toLocaleString():'—'],['User Agent Hash',selected.user_agent_hash||'—'],['Notes',selected.notes||'None']].map(([k,v])=>(
              <div key={k} style={{display:'flex',justifyContent:'space-between',padding:'8px 0',borderBottom:`1px solid ${C.border}`,gap:8}}>
                <span style={{fontSize:12,color:C.textMuted,flexShrink:0}}>{k}</span>
                <span style={{fontSize:12,fontWeight:500,color:C.textPrimary,textAlign:'right',wordBreak:'break-all',fontFamily:k==='User Agent Hash'?'monospace':'inherit'}}>{v}</span>
              </div>
            ))}
          </div>

          {/* Block button */}
          <button onClick={()=>blockToggle(selected)} disabled={blocking}
            style={{padding:'11px',borderRadius:10,border:'none',background:selected.is_blocked?C.success:C.danger,color:'#fff',fontSize:13,fontWeight:700,cursor:blocking?'default':'pointer',width:'100%'}}>
            {selected.is_blocked?'✅ Unblock Entity':'🚫 Block This Entity'}
          </button>
        </div>
      )}
    </div>
  );
}