import{useState,useEffect}from'react';
import{C,BADGE}from'../theme';

export function Badge({type,children,size='sm'}){
  const k=(type||String(children||'')).toLowerCase();
  const s=BADGE[k]||{bg:'#F8FAFC',color:'#475569',border:'#CBD5E1'};
  return<span style={{background:s.bg,color:s.color,border:`1px solid ${s.border}`,padding:size==='sm'?'2px 8px':'4px 12px',borderRadius:6,fontSize:size==='sm'?11:12,fontWeight:600,textTransform:'uppercase',letterSpacing:'0.05em',whiteSpace:'nowrap'}}>{children}</span>;
}

export function ScoreBar({value}){
  const pct=Math.round((value||0)*100);
  const color=pct>=80?C.danger:pct>=50?C.warning:C.success;
  return<div style={{display:'flex',alignItems:'center',gap:8}}><div style={{flex:1,height:6,background:C.surfaceAlt,borderRadius:3,border:`1px solid ${C.border}`}}><div style={{width:`${pct}%`,height:'100%',background:color,borderRadius:3}}/></div><span style={{fontSize:11,fontWeight:700,color,minWidth:32}}>{pct}%</span></div>;
}

export function StatCard({icon,label,value,sub,color,animate}){
  const[disp,setDisp]=useState(0);
  const raw=typeof value==='number'?value:parseInt(String(value||'0').replace(/,/g,''))||0;
  useEffect(()=>{
    if(!animate||isNaN(raw)){setDisp(value);return;}
    let n=0;const step=Math.max(1,Math.ceil(raw/40));
    const t=setInterval(()=>{n+=step;if(n>=raw){setDisp(raw.toLocaleString());clearInterval(t);}else setDisp(n.toLocaleString());},20);
    return()=>clearInterval(t);
  },[raw,animate,value]);
  return(
    <div style={{background:C.surface,border:`1px solid ${C.border}`,borderRadius:12,padding:'18px 20px',display:'flex',alignItems:'flex-start',gap:14,boxShadow:'0 1px 4px rgba(15,39,68,0.06)',transition:'box-shadow 0.2s'}}
      onMouseEnter={e=>e.currentTarget.style.boxShadow='0 6px 20px rgba(15,39,68,0.1)'}
      onMouseLeave={e=>e.currentTarget.style.boxShadow='0 1px 4px rgba(15,39,68,0.06)'}>
      <div style={{width:46,height:46,borderRadius:12,background:`${color}18`,display:'flex',alignItems:'center',justifyContent:'center',fontSize:22,flexShrink:0}}>{icon}</div>
      <div style={{flex:1}}>
        <div style={{fontSize:11,color:C.textMuted,fontWeight:600,textTransform:'uppercase',letterSpacing:'0.06em',marginBottom:4}}>{label}</div>
        <div style={{fontSize:30,fontWeight:800,color:C.textPrimary,lineHeight:1,fontVariantNumeric:'tabular-nums'}}>{animate?disp:(value??'—')}</div>
        {sub&&<div style={{fontSize:11,color:C.textMuted,marginTop:4}}>{sub}</div>}
      </div>
    </div>
  );
}

export function Btn({children,onClick,variant='primary',disabled,size='md',style={}}){
  const sz={sm:{padding:'5px 12px',fontSize:12},md:{padding:'9px 18px',fontSize:13},lg:{padding:'12px 24px',fontSize:14}};
  const vr={primary:{background:C.accent,color:'#fff',border:'none'},danger:{background:C.danger,color:'#fff',border:'none'},success:{background:C.success,color:'#fff',border:'none'},ghost:{background:'transparent',color:C.textSecondary,border:`1px solid ${C.border}`},outline:{background:'transparent',color:C.accent,border:`1px solid ${C.accent}`}};
  return<button onClick={disabled?undefined:onClick} style={{...sz[size],...vr[variant],borderRadius:8,cursor:disabled?'not-allowed':'pointer',fontWeight:600,opacity:disabled?0.5:1,display:'inline-flex',alignItems:'center',gap:6,transition:'opacity 0.15s',...style}}>{children}</button>;
}

export function Input({placeholder,value,onChange,type='text',style={}}){
  return<input type={type} placeholder={placeholder} value={value} onChange={e=>onChange(e.target.value)} style={{padding:'8px 12px',borderRadius:8,border:`1px solid ${C.border}`,fontSize:13,color:C.textPrimary,background:C.surface,outline:'none',width:'100%',...style}} onFocus={e=>e.target.style.borderColor=C.accent} onBlur={e=>e.target.style.borderColor=C.border}/>;
}

export function Select({value,onChange,options,style={}}){
  return<select value={value} onChange={e=>onChange(e.target.value)} style={{padding:'8px 12px',borderRadius:8,border:`1px solid ${C.border}`,fontSize:13,color:C.textPrimary,background:C.surface,outline:'none',cursor:'pointer',...style}}>{options.map(o=><option key={o.value} value={o.value}>{o.label}</option>)}</select>;
}

export function Modal({open,onClose,title,children,width=580}){
  useEffect(()=>{const e=ev=>{if(ev.key==='Escape')onClose();};document.addEventListener('keydown',e);return()=>document.removeEventListener('keydown',e);},[onClose]);
  if(!open)return null;
  return(
    <div style={{position:'fixed',inset:0,background:'rgba(15,39,68,0.5)',zIndex:1000,display:'flex',alignItems:'center',justifyContent:'center',padding:20}} onClick={onClose}>
      <div style={{background:C.surface,borderRadius:14,padding:28,maxWidth:width,width:'100%',boxShadow:'0 24px 64px rgba(15,39,68,0.2)',maxHeight:'88vh',overflowY:'auto'}} onClick={e=>e.stopPropagation()}>
        <div style={{display:'flex',justifyContent:'space-between',alignItems:'center',marginBottom:20}}>
          <h3 style={{margin:0,fontSize:17,fontWeight:700,color:C.textPrimary}}>{title}</h3>
          <button onClick={onClose} style={{background:'none',border:'none',cursor:'pointer',fontSize:20,color:C.textMuted}}>✕</button>
        </div>
        {children}
      </div>
    </div>
  );
}

export function Toggle({value,onChange,label}){
  return(
    <div style={{display:'flex',alignItems:'center',gap:10,cursor:'pointer'}} onClick={()=>onChange(!value)}>
      <div style={{width:44,height:24,borderRadius:12,background:value?C.accent:C.border,position:'relative',transition:'background 0.2s',flexShrink:0}}>
        <div style={{width:18,height:18,borderRadius:'50%',background:'#fff',position:'absolute',top:3,left:value?23:3,transition:'left 0.2s',boxShadow:'0 1px 4px rgba(0,0,0,0.2)'}}/>
      </div>
      {label&&<span style={{fontSize:13,color:C.textPrimary,fontWeight:500}}>{label}</span>}
    </div>
  );
}

export function Notification({message,type='danger',onClose}){
  useEffect(()=>{const t=setTimeout(onClose,5000);return()=>clearTimeout(t);},[onClose]);
  const colors={danger:{bg:C.danger,icon:'🚨'},success:{bg:C.success,icon:'✅'},info:{bg:C.info,icon:'ℹ️'},warning:{bg:C.warning,icon:'⚠️'}};
  const cl=colors[type]||colors.info;
  return<div style={{position:'fixed',top:20,right:20,zIndex:2000,background:cl.bg,color:'#fff',padding:'14px 20px',borderRadius:12,fontSize:13,fontWeight:600,boxShadow:'0 8px 32px rgba(0,0,0,0.2)',display:'flex',alignItems:'center',gap:10,maxWidth:400,animation:'slideIn 0.3s ease'}}><span style={{fontSize:18}}>{cl.icon}</span><span style={{flex:1}}>{message}</span><button onClick={onClose} style={{background:'rgba(255,255,255,0.2)',border:'none',color:'#fff',borderRadius:6,cursor:'pointer',padding:'2px 8px'}}>✕</button></div>;
}

export function EmptyState({icon='📭',title,sub}){
  return<div style={{textAlign:'center',padding:'56px 24px',color:C.textMuted}}><div style={{fontSize:44,marginBottom:12}}>{icon}</div><div style={{fontSize:15,fontWeight:600,color:C.textSecondary,marginBottom:6}}>{title}</div>{sub&&<div style={{fontSize:13}}>{sub}</div>}</div>;
}

export function Spinner(){
  return<div style={{display:'flex',justifyContent:'center',padding:48}}><div style={{width:36,height:36,border:`3px solid ${C.border}`,borderTop:`3px solid ${C.accent}`,borderRadius:'50%',animation:'spin 0.8s linear infinite'}}/></div>;
}

export function SectionCard({title,action,children,style={}}){
  return(
    <div style={{background:C.surface,border:`1px solid ${C.border}`,borderRadius:12,padding:'20px 22px',boxShadow:'0 1px 4px rgba(15,39,68,0.06)',...style}}>
      {(title||action)&&<div style={{display:'flex',alignItems:'center',justifyContent:'space-between',marginBottom:16}}>{title&&<h3 style={{margin:0,fontSize:14,fontWeight:700,color:C.textPrimary}}>{title}</h3>}{action}</div>}
      {children}
    </div>
  );
}