import{useState,useEffect,useRef,useCallback}from'react';
import{C}from'./theme';
import{Notification}from'./components/UI';
import{connectWS}from'./api';
import DashboardPage from'./pages/DashboardPage';
import AlertsPage from'./pages/AlertsPage';
import CasesPage from'./pages/CasesPage';
import EntitiesPage from'./pages/EntitiesPage';
import SettingsPage from'./pages/SettingsPage';
import ActivityPage from'./pages/ActivityPage';

const CSS=`
*{box-sizing:border-box;margin:0;padding:0;}
body{font-family:'Inter','Segoe UI',system-ui,sans-serif;background:${C.bg};color:${C.textPrimary};}
::-webkit-scrollbar{width:5px;height:5px;}
::-webkit-scrollbar-thumb{background:${C.borderAlt};border-radius:3px;}
@keyframes spin{to{transform:rotate(360deg);}}
@keyframes slideIn{from{opacity:0;transform:translateX(20px);}to{opacity:1;transform:translateX(0);}}
@keyframes fadeUp{from{opacity:0;transform:translateY(10px);}to{opacity:1;transform:translateY(0);}}
.page{animation:fadeUp 0.2s ease;}
`;

const NAV=[
  {id:'dashboard',icon:'📊',label:'Dashboard'},
  {id:'alerts',icon:'🚨',label:'Alerts',badge:true},
  {id:'cases',icon:'📁',label:'Cases'},
  {id:'entities',icon:'🖥️',label:'Entities'},
  {id:'activity',icon:'📋',label:'Activity Log'},
  {id:'settings',icon:'⚙️',label:'Settings'},
];

const PAGES={dashboard:DashboardPage,alerts:AlertsPage,cases:CasesPage,entities:EntitiesPage,activity:ActivityPage,settings:SettingsPage};

function Sidebar({page,setPage,alertBadge,wsStatus}){
  const[col,setCol]=useState(false);
  const w=col?64:228;
  return(
    <div style={{width:w,background:C.sidebar,height:'100vh',position:'fixed',left:0,top:0,zIndex:200,display:'flex',flexDirection:'column',transition:'width 0.25s ease',overflow:'hidden',flexShrink:0}}>
      {/* Logo */}
      <div style={{padding:col?'20px 0':'20px 16px',borderBottom:'1px solid rgba(255,255,255,0.08)',display:'flex',alignItems:'center',gap:12,justifyContent:col?'center':'flex-start',flexShrink:0}}>
        <div style={{width:38,height:38,background:C.accent,borderRadius:10,display:'flex',alignItems:'center',justifyContent:'center',fontSize:20,flexShrink:0}}>🛡️</div>
        {!col&&<div><div style={{color:'#fff',fontWeight:800,fontSize:15,lineHeight:1}}>AI-IDS</div><div style={{color:'rgba(255,255,255,0.4)',fontSize:11,marginTop:2}}>Security Monitor</div></div>}
      </div>

      {/* Nav items */}
      <nav style={{flex:1,padding:'10px 6px',overflowY:'auto'}}>
        {NAV.map(n=>{
          const active=page===n.id;
          return(
            <button key={n.id} onClick={()=>setPage(n.id)} title={col?n.label:undefined}
              style={{width:'100%',display:'flex',alignItems:'center',gap:10,padding:col?'11px 0':'10px 12px',justifyContent:col?'center':'flex-start',borderRadius:10,border:'none',cursor:'pointer',marginBottom:2,background:active?'rgba(255,255,255,0.12)':'transparent',color:active?'#fff':'rgba(255,255,255,0.55)',transition:'all 0.15s',position:'relative'}}
              onMouseEnter={e=>{if(!active)e.currentTarget.style.background='rgba(255,255,255,0.07)';}}
              onMouseLeave={e=>{if(!active)e.currentTarget.style.background='transparent';}}>
              {active&&<div style={{position:'absolute',left:0,top:'20%',height:'60%',width:3,background:C.accent,borderRadius:'0 3px 3px 0'}}/>}
              <span style={{fontSize:18,flexShrink:0}}>{n.icon}</span>
              {!col&&<span style={{fontSize:13,fontWeight:active?600:400,flex:1,textAlign:'left'}}>{n.label}</span>}
              {!col&&n.badge&&alertBadge>0&&<span style={{background:C.danger,color:'#fff',borderRadius:10,fontSize:10,fontWeight:700,padding:'1px 6px',minWidth:18,textAlign:'center'}}>{alertBadge>99?'99+':alertBadge}</span>}
            </button>
          );
        })}
      </nav>

      {/* WS status */}
      <div style={{padding:col?'12px 0':'12px 16px',borderTop:'1px solid rgba(255,255,255,0.08)',display:'flex',alignItems:'center',gap:8,justifyContent:col?'center':'flex-start',flexShrink:0}}>
        <div style={{width:8,height:8,borderRadius:'50%',flexShrink:0,background:wsStatus==='connected'?'#22C55E':wsStatus==='connecting'?'#F59E0B':'#EF4444',boxShadow:wsStatus==='connected'?'0 0 0 3px rgba(34,197,94,0.25)':'none'}}/>
        {!col&&<span style={{color:'rgba(255,255,255,0.4)',fontSize:11}}>{wsStatus==='connected'?'Live Connected':wsStatus==='connecting'?'Connecting…':'Offline'}</span>}
      </div>

      {/* Collapse toggle */}
      <button onClick={()=>setCol(!col)} style={{position:'absolute',right:-12,top:'50%',transform:'translateY(-50%)',width:24,height:24,borderRadius:'50%',background:C.sidebar,border:`2px solid ${C.borderAlt}`,cursor:'pointer',color:'rgba(255,255,255,0.5)',fontSize:9,display:'flex',alignItems:'center',justifyContent:'center',zIndex:201}}>{col?'▶':'◀'}</button>
    </div>
  );
}

function TopBar({page,ml,wsStatus,globalSearch,setGlobalSearch,notifCount,onNotifClick}){
  const titles={dashboard:'Overview Dashboard',alerts:'Security Alerts',cases:'Investigation Cases',entities:'Network Entities',activity:'Activity Log',settings:'Advanced Settings'};
  const[time,setTime]=useState('');
  useEffect(()=>{const tick=()=>setTime(new Date().toLocaleTimeString('en-US',{hour:'2-digit',minute:'2-digit',second:'2-digit'}));tick();const t=setInterval(tick,1000);return()=>clearInterval(t);},[]);
  return(
    <div style={{position:'fixed',top:0,left:0,right:0,height:56,background:C.topbar,borderBottom:`1px solid ${C.border}`,display:'flex',alignItems:'center',padding:'0 24px',gap:14,zIndex:100,boxShadow:'0 1px 4px rgba(15,39,68,0.05)'}}>
      <div style={{width:228,flexShrink:0}}/>
      <h1 style={{fontSize:15,fontWeight:700,color:C.textPrimary,flex:1}}>{titles[page]}</h1>

      {/* ML status pill */}
      {ml&&<div style={{display:'flex',alignItems:'center',gap:6,background:C.surfaceAlt,border:`1px solid ${C.border}`,borderRadius:8,padding:'5px 12px',fontSize:12,color:C.textSecondary}}>
        <span style={{width:7,height:7,borderRadius:'50%',background:ml.is_trained?C.success:C.warning,display:'inline-block'}}/>
        <span>ML {ml.is_trained?'Ready':'Untrained'}</span>
        {ml.threshold&&<span style={{color:C.textMuted}}>· {ml.threshold.toFixed(4)}</span>}
      </div>}

      {/* Global search */}
      <div style={{position:'relative',width:260}}>
        <span style={{position:'absolute',left:10,top:'50%',transform:'translateY(-50%)',fontSize:13,color:C.textMuted}}>🔍</span>
        <input value={globalSearch} onChange={e=>setGlobalSearch(e.target.value)} placeholder="Search alerts, IPs, cases…"
          style={{width:'100%',padding:'7px 12px 7px 30px',borderRadius:8,border:`1px solid ${C.border}`,fontSize:13,color:C.textPrimary,background:C.surfaceAlt,outline:'none'}}
          onFocus={e=>e.target.style.borderColor=C.accent} onBlur={e=>e.target.style.borderColor=C.border}/>
      </div>

      {/* Clock */}
      <div style={{fontSize:12,color:C.textMuted,fontVariantNumeric:'tabular-nums',background:C.surfaceAlt,padding:'5px 10px',borderRadius:8,border:`1px solid ${C.border}`,flexShrink:0}}>🕐 {time}</div>

      {/* Bell */}
      <div style={{position:'relative',cursor:'pointer',flexShrink:0}} onClick={onNotifClick}>
        <span style={{fontSize:20}}>🔔</span>
        {notifCount>0&&<span style={{position:'absolute',top:-4,right:-4,background:C.danger,color:'#fff',borderRadius:'50%',fontSize:9,fontWeight:700,width:16,height:16,display:'flex',alignItems:'center',justifyContent:'center'}}>{notifCount}</span>}
      </div>
    </div>
  );
}

export default function App(){
  const[page,setPage]=useState(()=>localStorage.getItem('ids_page')||'dashboard');
  const[wsStatus,setWsStatus]=useState('connecting');
  const[alertBadge,setAlertBadge]=useState(0);
  const[notifs,setNotifs]=useState([]);
  const[globalSearch,setGlobalSearch]=useState('');
  const[mlStatus,setMlStatus]=useState(null);
  const wsRef=useRef(null);

  useEffect(()=>{localStorage.setItem('ids_page',page);},[page]);

  // Fetch ML status
  useEffect(()=>{
    import('./api').then(({default:api})=>{
      api.getMLStatus().then(r=>setMlStatus(r.data)).catch(()=>{});
    });
    const t=setInterval(()=>{
      import('./api').then(({default:api})=>{api.getMLStatus().then(r=>setMlStatus(r.data)).catch(()=>{});});
    },15000);
    return()=>clearInterval(t);
  },[]);

  // WebSocket
  useEffect(()=>{
    setWsStatus('connecting');
    const ws=connectWS('/ws/alerts/',(data)=>{
      if(data.type==='new_alert'){
        setAlertBadge(p=>p+1);
        const n={id:Date.now(),message:`New ${(data.risk_level||'').toUpperCase()} alert: ${(data.attack_type||'').replace(/_/g,' ')}`,type:data.risk_level==='critical'?'danger':'warning'};
        setNotifs(p=>[...p,n]);
        setTimeout(()=>setNotifs(p=>p.filter(x=>x.id!==n.id)),5000);
      }
    },()=>setWsStatus('connected'));
    wsRef.current=ws;
    ws.onclose=()=>setWsStatus('offline');
    ws.onerror=()=>setWsStatus('offline');
    return()=>{try{ws.close();}catch{}};
  },[]);

  const goPage=useCallback((p)=>{setPage(p);if(p==='alerts')setAlertBadge(0);},[]);
  const PageComp=PAGES[page]||DashboardPage;

  return(
    <>
      <style>{CSS}</style>
      <Sidebar page={page} setPage={goPage} alertBadge={alertBadge} wsStatus={wsStatus}/>
      <TopBar page={page} ml={mlStatus} wsStatus={wsStatus} globalSearch={globalSearch} setGlobalSearch={setGlobalSearch} notifCount={notifs.length} onNotifClick={()=>setNotifs([])}/>
      {notifs.slice(-1).map(n=><Notification key={n.id} message={n.message} type={n.type} onClose={()=>setNotifs(p=>p.filter(x=>x.id!==n.id))}/>)}
      <main style={{marginLeft:228,marginTop:56,padding:24,minHeight:'calc(100vh - 56px)'}}>
        <div className="page" key={page}>
          <PageComp globalSearch={globalSearch} onNavigate={goPage}/>
        </div>
      </main>
    </>
  );
}