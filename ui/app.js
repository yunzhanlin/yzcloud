'use strict'
const el=id=>document.getElementById(id)
const key=location.hash.slice(1)||sessionStorage.getItem('session')
history.replaceState(null,'','/')
if(key)sessionStorage.setItem('session',key)
let data,view='hosts',mode='',visible=[],pending=false,lastResponse=0
const selected=new Set()
let saving=false
function selection(){
 const size=selected.size
 const idsOnly=visible.some(r=>selected.has(r.Name)&&r.State==='ids')
 el('all').checked=!!size&&size===visible.length
 el('all').indeterminate=!!size&&size<visible.length
 el('all').disabled=!visible.length||saving
 el('preview').disabled=(idsOnly&&el('operation').value!=='ids-sync')||!size||saving||data?.Maintenance?.State==='处理中'||data?.Maintenance?.State==='待核对'
 el('count').textContent='已选 '+size+' 台'
 el('apply').disabled=!size||saving||!data||data.Running
 el('inspect').disabled=data?.Role==='viewer'||idsOnly||el('apply').disabled
}
const states={ids:'仅 IDS',ok:'正常',warning:'告警',denied:'授权失效',offline:'连接失败',invalid:'采样异常'}
const stamp=t=>new Date(t).toLocaleString('zh-CN',{hour12:false})
const percent=v=>Number.isFinite(v)?v.toFixed(1)+'%':'—'
function node(tag,text,cls){
 const n=document.createElement(tag)
 n.textContent=text
 if(cls)n.className=cls
 return n
}
function render(){
 if(!data)return
 const rows=data.Rows||[]
 const group=el('group').value
 const q=el('query').value.trim().toLowerCase()
 const match=r=>(!group||r.Group===group)&&[r.Name,r.Group,r.Metrics?.hostname,r.Metrics?.os,r.Metrics?.arch,r.Metrics?.kernel].some(v=>v?.toLowerCase().includes(q))
 const filtered=rows.filter(match)
 const active=r=>!mode||(mode==='bad'?!['ok','warning','ids'].includes(r.State):r.State===mode)
 const kinds=[['','全部'],['ok','正常'],['warning','资源告警'],['bad','连接或采样异常']]
 if(rows.some(r=>r.State==='ids'))kinds.push(['ids','仅 IDS'])
 el('stats').replaceChildren(...kinds.map(([k,title])=>{
  const n=node('button',title)
  n.setAttribute('aria-pressed',mode===k)
  const total=filtered.filter(r=>!k||(k==='bad'?!['ok','warning','ids'].includes(r.State):r.State===k)).length
  n.append(node('b',total,k==='bad'&&total?'offline':total?k:''))
  n.onclick=()=>{mode=k;view='hosts';render()}
  return n
 }))
 const main=view==='hosts', logs=view==='activities'
 for(const v of ['hosts','assets','events','activities'])el(v).setAttribute('aria-pressed',v===view)
 const assets=view==='assets'
 const heads=assets?['主机','系统','架构','内核','CPU 核数','内存','磁盘','交换空间','运行时间']:main?['主机 / 分组','状态','CPU','内存','磁盘','告警阈值','Nginx','响应时间','采样时间']:logs?['操作时间','主机','操作','结果','请求编号']:['变更时间','主机','状态','说明']
 const header=document.createElement('tr')
 header.append(...heads.map(x=>node('th',x)))
 el('columns').replaceChildren(header)
 const names=new Set(filtered.map(r=>r.Name))
 visible=(main||assets)?filtered.filter(active):((logs?data.Activities:data.Events)||[]).filter(r=>names.has(r.Name)).reverse()
 el('batch').hidden=!main
 el('board').hidden=!main
 if(main)renderBoard()
 const shown=new Set(visible.map(r=>r.Name))
 for(const name of selected)if(!main||!shown.has(name))selected.delete(name)
 selection()
 const lines=visible.map(r=>{
  const m=r.Metrics, tr=node('tr','')
  if(assets){
   for(const value of [r.Name,m?.os,m?.arch,m?.kernel,m?.cpu_cores,capacity(m?.memory_total),capacity(m?.disk_total),capacity(m?.swap_total),uptime(m?.uptime_seconds)])tr.append(node('td',value||'—'))
   return tr
  }
  if(logs){
   const result=states[r.Result]||r.Result
   const cls=states[r.Result]?r.Result:/失败|未知|无效|未执行/.test(result)?'offline':result==='待核对'?'warning':''
   tr.append(node('td',stamp(r.At)),node('td',r.Name),node('td',r.Action),node('td',result,cls),node('td',r.RequestID||'—'))
   return tr
  }
  const state=node('td',states[r.State],r.State)
  if(!main){tr.append(node('td',stamp(r.At)),node('td',r.Name),state,node('td',r.Reason||'恢复正常'));return tr}
  const title=node('td',r.Name)
  const box=node('input','')
  box.type='checkbox';box.checked=selected.has(r.Name);box.disabled=saving
  box.setAttribute('aria-label','选择 '+r.Name)
  box.onchange=()=>{if(box.checked)selected.add(r.Name);else selected.delete(r.Name);selection()}
  title.prepend(box)
  title.append(node('small',[r.Group,m?.hostname].filter(Boolean).join(' · ')))
  if(r.TerminalID&&/^[0-9a-f]{24}$/.test(r.TerminalID)){
   const open=node('button',r.ViaJump?'堡垒机':'终端')
   open.onclick=()=>{el('terminalName').textContent=r.Name;el('terminalCommand').value='yzcloud -terminal-id '+r.TerminalID+(r.ViaJump?' -audit ./sessions.jsonl':'')+(data.Encrypted?' -key-file KEY_FILE':'');el('terminal').showModal();el('terminalCommand').select()}
   title.append(open)
  }
  if(r.Reason)state.append(node('small',r.Reason))
  tr.append(title,state)
  for(const v of [m?.cpu_percent,m?.memory_percent,m?.disk_percent])tr.append(node('td',percent(v),v>=r.Warn?'warning':''))
  tr.append(node('td',r.State==='ids'?'—':r.Warn+'%'),node('td',m?.nginx_active==null?'—':m.nginx_active?'运行中':'已停止'),
   node('td',['offline','ids'].includes(r.State)?'—':r.Latency+' ms'),node('td',m?stamp(m.sampled_at):'—'))
  return tr
 })
 if(!lines.length){const row=node('tr','');const cell=node('td','暂无记录');cell.colSpan=heads.length;row.append(cell);lines.push(row)}
 el('rows').replaceChildren(...lines)
 el('hint').textContent=(assets||main)?'显示 '+visible.length+' 台 · 每 30 秒采样，未采集的指标显示为 —':logs?'显示 '+visible.length+' 条 · 仅保留本次运行最近 200 条操作记录':'仅显示本次运行最近 200 次状态变化'
 el('updated').textContent=data.Running?'正在采样…':data.Rows?'上次全量采样 '+stamp(data.Updated):'等待首次采样'
 el('export').disabled=!visible.length
 el('refresh').disabled=data.Running||saving
 showInspection()
 showMaintenance()
 showArchives(main)
 renderMembers(main)
}
async function load(refresh=false){
 if(saving||pending||!refresh&&document.hidden)return
 pending=true
 try{
  const res=await fetch(refresh?'/api/refresh':'/api/status',{method:refresh?'POST':'GET',headers:{Authorization:'Bearer '+key},signal:AbortSignal.timeout(8000)})
  el('signin').hidden=res.status!==401
  if(!res.ok)throw Error(res.status===401?'访问凭据无效，请使用当前启动地址':'读取失败')
  data=await res.json()
  if(!data.Rows||Date.now()-Date.parse(data.Updated)>120000){
   if(data.Rows)throw Error('采样已过期')
  }
  if(data.Rows){
   const prev=el('group').value
   el('group').replaceChildren(new Option('全部分组',''))
   for(const group of new Set(data.Rows.map(r=>r.Group)))el('group').append(new Option(group,group))
   if(data.Rows.some(r=>r.Group===prev))el('group').value=prev
  }
  lastResponse=Date.now()
  el('error').hidden=true;render()
 }catch(e){
  el('error').textContent=e.message;el('error').hidden=false
  el('logout').hidden=true;el('book').hidden=true;el('bookSecret').value='';el('bookRows').replaceChildren();el('members').hidden=true;el('memberRows').replaceChildren();el('board').hidden=true;el('trends').replaceChildren();el('archives').hidden=true;el('scope').textContent='连接异常';el('inspection').hidden=true;el('maintenance').hidden=true;data=null;visible=[];selected.clear();selection();el('rows').replaceChildren();
 el('stats').replaceChildren();el('updated').textContent='';el('export').disabled=true;el('refresh').disabled=false
 }finally{pending=false}
}
el('query').oninput=el('group').onchange=render
for(const v of ['hosts','assets','events','activities'])el(v).onclick=()=>{view=v;mode='';render()}
el('refresh').onclick=()=>load(true)
el('export').onclick=()=>download(view,{updated:data.Updated,rows:visible.map(({TerminalID,...row})=>row)})
function download(kind,value){
 const blob=new Blob([JSON.stringify(value,null,2)],{type:'application/json'})
 const link=node('a','');link.href=URL.createObjectURL(blob);link.download='yzcloud-'+kind+'.json';link.click();setTimeout(()=>URL.revokeObjectURL(link.href),1000)
}
document.addEventListener('visibilitychange',()=>{if(!document.hidden)load()})
load();setInterval(()=>{if(Date.now()-lastResponse>=2500)load()},3000)

el('all').onchange=()=>{
 selected.clear()
 if(el('all').checked)for(const row of visible)selected.add(row.Name)
 render()
}
el('apply').onclick=async()=>{
 if(saving||pending||!data||!selected.size)return
 const group=el('target').value.trim(),warn=el('warn'),notice=el('notice')
 if(!warn.reportValidity())return
 if(!group&&!warn.value){notice.textContent='请填写分组或阈值';return}
 const body={Revision:data.Revision,Names:[...selected]}
 if(group)body.Group=group
 if(warn.value)body.Warn=warn.valueAsNumber
 if(!confirm('修改 '+selected.size+' 台主机的本地设置？'+(group?' 分组 '+group:'')+(warn.value?' 阈值 '+warn.value+'%':'')))return
 saving=true;render()
 notice.textContent='正在保存'
 try{
  const res=await fetch('/api/settings',{method:'POST',headers:{Authorization:'Bearer '+key,'Content-Type':'application/json'},body:JSON.stringify(body),signal:AbortSignal.timeout(8000)})
  if(res.status!==204)throw Error([400,409].includes(res.status)?await res.text():'保存失败')
  selected.clear();warn.value='';el('target').value=''
  notice.textContent='已保存 '+body.Names.length+' 台'
 }catch(e){notice.textContent=e.name==='Error'?e.message:'请求异常，请核对设置'}
 finally{saving=false;await load()}
}

const failed=r=>r.State!=='ok'&&r.State!=='warning'
function showInspection(){
 const task=data.Inspection
 el('inspection').hidden=!task||view!=='hosts'
 if(!task)return
 const rows=task.Results||[]
 const errors=rows.filter(failed)
 const alerts=rows.filter(r=>r.State==='warning')
 el('summary').textContent=task.Finished
  ? '最近巡检 '+stamp(task.Finished)+' · '+task.Total+' 台，正常 '+(rows.length-errors.length-alerts.length)+'，告警 '+alerts.length+'，失败 '+errors.length
  : '正在巡检 '+task.Completed+' / '+task.Total
 el('retry').disabled=data.Running||saving||!errors.length
 el('report').disabled=!task.Finished
 el('detail').hidden=!task.Finished
 el('results').replaceChildren(...rows.map(r=>node('li',[r.Name,states[r.State],r.Reason===states[r.State]?'':r.Reason].filter(Boolean).join(' · '),r.State)))
}
async function inspect(names){
 if(!data||data.Running||saving||!names.length)return
 if(pending){el('notice').textContent='正在读取状态，请稍后重试';return}
 saving=true
 render()
 const notice=el('notice')
 notice.textContent='正在提交'
 try{
  const response=await fetch('/api/inspect',{method:'POST',headers:{Authorization:'Bearer '+key,'Content-Type':'application/json'},body:JSON.stringify({Revision:data.Revision,Names:names}),signal:AbortSignal.timeout(8000)})
  if(response.status!==202)throw Error([400,409,429].includes(response.status)?await response.text():'巡检提交失败')
  notice.textContent=''
 }catch(e){notice.textContent=e.name==='Error'?e.message:'请求异常，请核对巡检记录'}
 finally{saving=false;await load()}
}
el('inspect').onclick=()=>inspect([...selected])
el('report').onclick=()=>download('inspection',data.Inspection)
el('retry').onclick=()=>{
 const names=data.Inspection.Results.filter(failed).map(r=>r.Name)
 if(confirm('重新巡检上一批失败的 '+names.length+' 台主机？'))inspect(names)
}

function showMaintenance(){
 el('scope').textContent=data.MaintenanceEnabled?'已配置受限维护':'远端只读'
 el('maintenance').hidden=!data.MaintenanceEnabled||view!=='hosts'
 const operation=el('operation')
 for(const option of operation.options)option.disabled=option.hidden=option.value==='ids-sync'?!data.IDSEnabled:!data.NginxEnabled
 if(data.MaintenanceEnabled&&operation.selectedOptions[0]?.disabled)operation.value=data.IDSEnabled?'ids-sync':'nginx-check'
 el('rollingLabel').hidden=operation.value!=='nginx-reload'
 const batch=data.Maintenance
 if(!batch)return
 const title=batch.Command==='ids-sync'?'IDS 规则同步':batch.Command==='nginx-reload'?(batch.Rolling?'逐台重载':'并发重载'):'检查配置'
 const verified=batch.Rows.filter(r=>r.State==='已验签并缓存')
 const mismatch=new Set(verified.map(r=>r.Sequence)).size>1
 const ready=batch.State==='待确认'
 const expired=ready&&Date.now()>=Date.parse(batch.Deadline)
 el('phase').textContent=title+' · '+batch.Rows.length+' 台 · '+(expired?'计划已过期':batch.State)+(verified.length?' · 已验签 '+verified.length+' 台':'')+(mismatch?' · 规则期号不一致':'')+(ready&&!expired?'（截止 '+stamp(batch.Deadline)+'）':'')
 el('execute').hidden=!ready||expired
 el('execute').disabled=saving
 el('reconcile').hidden=batch.State!=='待核对'
 el('reconcile').textContent=batch.Command==='ids-sync'?'查询同步结果':'查询原回执'
 el('reconcile').disabled=saving
 el('exportMaintenance').hidden=batch.State==='处理中'
 el('receipts').replaceChildren(...batch.Rows.map(row=>{
  const li=node('li','')
  li.append(node('span',row.Name+(row.Sequence?' · 第 '+row.Sequence+' 期':'')+(row.Checked?' · '+stamp(row.Checked*1000):'')),node('span',row.State,/失败|未知|无效|待核对|未执行/.test(row.State)?'offline':''),node('code',row.Plan?'计划 '+row.Plan.slice(0,12):'—'),node('code','请求 '+row.ID))
  return li
 }))
}
async function maintenance(body){
 if(!data||!data.MaintenanceEnabled||saving)return
 const issue=el('issue')
 if(pending){issue.textContent='正在刷新，请稍后重试';issue.hidden=false;return}
 issue.hidden=true
 saving=true
 render()
 try{
  const response=await fetch('/api/maintenance',{method:'POST',headers:{Authorization:'Bearer '+key,'Content-Type':'application/json'},body:JSON.stringify(body),signal:AbortSignal.timeout(8000)})
  if(response.status!==202)throw Error([400,409].includes(response.status)?await response.text():'请求未确认，请查看原批次')
 }catch(e){issue.textContent=e.name==='Error'?e.message:'请求状态未知，请核对原批次';issue.hidden=false}
 finally{saving=false;await load()}
}
el('operation').onchange=()=>{el('rollingLabel').hidden=el('operation').value!=='nginx-reload';selection()}
el('preview').onclick=()=>maintenance({Action:'plan',Command:el('operation').value,Rolling:el('operation').value==='nginx-reload'&&el('rolling').checked,Names:[...selected]})
el('execute').onclick=()=>{
 const b=data.Maintenance
 const what=b.Command==='ids-sync'?'请求一次 IDS 规则更新（不启动采集）':b.Command==='nginx-reload'?(b.Rolling?'逐台提交 Nginx 重载，异常停止':'并发提交 Nginx 重载信号'):'检查 Nginx 配置'
 if(confirm('按已预检的名单'+what+'？\n'+b.Rows.map(r=>r.Name+' · '+r.Plan.slice(0,12)).join('\n')))maintenance({Action:'execute',ID:b.ID,Confirm:b.Command+' '+b.ID})
}
el('reconcile').onclick=()=>maintenance({Action:'query',ID:data.Maintenance.ID})
el('exportMaintenance').onclick=()=>download('maintenance',data.Maintenance)

function showArchives(main){
 const rows=data.Archives||[]
 el('archives').hidden=!main||!rows.length
 const busy=rows.some(r=>r.Running)
 el('copies').replaceChildren(...rows.map((r,i)=>{
  const tr=node('tr',''),ops=node('td','')
  const hash=node('td',r.SHA256.slice(0,16)+'…')
  hash.title=r.SHA256
  for(const [action,label] of [['backup','备份'],['verify','核验'],['restore','恢复副本'],['verify-restored','核验恢复文件']]){
   const button=node('button',label)
   button.disabled=busy
   button.onclick=async()=>{
    const path=action==='verify-restored'?r.From:action==='verify'?r.To:action==='restore'?r.To+' → '+r.From:r.From+' → '+r.To
    if(!confirm(label+' '+path+'？\nSHA-256 '+r.SHA256+'\n'+r.Size+' 字节'))return
    const notice=el('archiveNotice')
    try{
     const response=await fetch('/api/archive',{method:'POST',headers:{Authorization:'Bearer '+key,'Content-Type':'application/json'},body:JSON.stringify({Index:i,Action:action,Confirm:action+' '+r.SHA256+' '+r.Request})})
     notice.textContent=response.status===202?'':'任务状态已变化，请核对记录'
    }catch{notice.textContent='请求结果未确认，请核对记录'}
    await load()
   }
   ops.append(button)
  }
  tr.append(node('td',r.From+' → '+r.To),node('td',r.Size.toLocaleString()+' B'),hash,node('td',r.State,r.State.includes('未确认')?'warning':''),ops)
  return tr
 }))
}
el('archiveExport').onclick=()=>download('archives',data.Archives)

el('terminalClose').onclick=()=>el('terminal').close()

function capacity(n){
 if(!Number.isSafeInteger(n)||n<0)return '—'
 return n===0?'0 B':n<1073741824?(n/1048576).toFixed(1)+' MiB':(n/1073741824).toFixed(1)+' GiB'
}
function uptime(t){
 if(!Number.isFinite(t)||t<0)return '—'
 return Math.floor(t/86400)+' 天 '+Math.floor(t%86400/3600)+' 小时 '+Math.floor(t%3600/60)+' 分'
}
function renderBoard(){
 const kind=el('rank').value
 const rows=visible.map(r=>{
  const points=data.History?.[r.Name]||[]
  const last=points.at(-1)
  const value=r.Metrics&&last?.At===r.Metrics.sampled_at?last?.[kind]:null
  return {r,points,value}
 }).sort((a,b)=>(b.value??-1)-(a.value??-1))
 const measured=rows.filter(x=>Number.isFinite(x.value))
 el('coverage').textContent='有效 '+measured.length+' / '+rows.length+' 台 · 最近一小时，最多 120 点'
 el('historyDownload').disabled=!rows.length
 el('trends').replaceChildren(...rows.map(({r,points,value})=>{
  const line=node('div','')
  const unit=kind==='Load'?'':'%'
  const current=Number.isFinite(value)?value.toFixed(2)+unit:'—'
  const alarm=kind!=='Load'&&Number.isFinite(value)&&value>=r.Warn
  line.append(node('span',r.Name),node('strong',current,alarm?'warning':''))
  const graph=node('canvas','')
  graph.width=480;graph.height=60
  graph.setAttribute('aria-label',r.Name+' '+current+' · '+points.length+' 个样本')
  const c=graph.getContext('2d')
  const max=kind==='Load'?Math.max(1,...points.map(p=>p.Load||0)):100
  const end=Date.parse(data.Updated)||Date.now()
  c.fillStyle=c.strokeStyle=alarm?'#a7540a':'#16805a'
  c.lineWidth=2
  let prev
  for(const p of points){
   const t=Date.parse(p.At),v=p[kind]
   if(!Number.isFinite(v)){prev=null;continue}
   const x=4+Math.min(1,Math.max(0,1-(end-t)/3600000))*472,y=56-52*v/max
   if(prev&&t-prev.t<75000){c.beginPath();c.moveTo(prev.x,prev.y);c.lineTo(x,y);c.stroke()}
   c.fillRect(x-2,y-2,4,4)
   prev={x,y,t}
  }
  line.append(graph)
  return line
 }))
}
el('rank').onchange=()=>{if(data)renderBoard()}
el('historyDownload').onclick=()=>download('history',visible.map(r=>({name:r.Name,points:data.History?.[r.Name]||[]})))

function renderMembers(main){
 const restricted=!!data.Role
 el('logout').hidden=!restricted
 el('book').hidden=!main||!data.Passwords||restricted
 el('members').hidden=!main||restricted
 el('activities').hidden=el('refresh').hidden=restricted
 el('target').parentElement.hidden=el('warn').parentElement.hidden=el('apply').hidden=restricted
 el('inspect').hidden=data.Role==='viewer'
 if(restricted){
  el('scope').textContent=data.Account+' · '+(data.Role==='viewer'?'只读':'巡检')
  return
 }
 el('scope').textContent+=data.Encrypted?' · 凭据已加密':' · 文件配置'
 el('createAccount').hidden=!data.AccountsEnabled
 el('memberRows').replaceChildren(...(data.Members||[]).map(m=>{
  const line=node('div','', 'board-controls')
  const revoke=node('button','撤销')
  revoke.onclick=()=>{if(confirm('撤销 '+m.Name+' 的访问授权？'))memberChange({Action:'revoke',ID:m.ID})}
  line.append(node('strong',m.Name),node('span',m.Role==='viewer'?'只读':'巡检'),node('span',m.Hosts.join('、')),node('span',m.Persistent?'长期账户':stamp(m.Expires*1000)+' 到期'),revoke)
  if(m.Persistent){
   const reset=node('button','重置密钥')
   reset.onclick=()=>{if(confirm('重置 '+m.Name+' 的密钥并注销当前会话？'))memberChange({Action:'reset',ID:m.ID})}
   const scope=node('button','修改授权')
   scope.onclick=()=>{
    const Hosts=[...selected],Role=el('memberRole').value
    if(!Hosts.length){el('memberResult').textContent='请勾选新的主机范围';return}
    if(confirm('将 '+m.Name+' 的授权改为'+(Role==='viewer'?'只读':'巡检')+'，重置密钥并仅允许以下主机？\n'+Hosts.join('\n')))memberChange({Action:'scope',ID:m.ID,Hosts,Role})
   }
   line.append(reset,scope)
  }
  return line
 }))
}
async function memberChange(body){
 if(!data||data.Role||saving)return
 const msg=el('memberResult')
 saving=true
 try{
  const res=await fetch('/api/access',{method:'POST',headers:{Authorization:'Bearer '+key,'Content-Type':'application/json'},body:JSON.stringify(body)})
  if(!res.ok){msg.textContent='请核对成员名称、授权范围和有效期';return}
  if(body.Action!=='revoke'){
   const temp=body.Action==='issue'
   el('issuedTitle').textContent=temp?'临时访问链接':'账户密钥'
   el('issuedNote').textContent=temp?'链接仅显示一次，请通过安全渠道交付。':'密钥仅显示一次。使用名称和密钥登录，有效期一小时，再次登录将注销上次会话。'
   el('memberLink').value=(temp?location.origin+'/#':'')+(await res.json()).key
   el('issued').showModal()
   el('memberLink').select()
  }
  msg.textContent=body.Action!=='revoke'?'授权已签发':'访问权限已撤销'
 }catch{msg.textContent='请求结果未确认，请核对成员列表'}
 finally{saving=false;await load()}
}
el('logout').onclick=async()=>{
 try{
  const r=await fetch('/api/logout',{method:'POST',headers:{Authorization:'Bearer '+key}})
  if(!r.ok&&r.status!==401)throw Error()
  sessionStorage.removeItem('session')
  location.reload()
 }catch{el('error').hidden=false;el('error').textContent='退出未确认，请重试'}
}
el('login').onclick=async()=>{
 const secret=el('loginKey').value.trim()
 el('loginKey').value=''
 try{
  const r=await fetch('/api/login',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({Name:el('loginName').value,Secret:secret})})
  if(!r.ok){el('loginResult').textContent='成员名称或密钥无效';return}
  sessionStorage.setItem('session',(await r.json()).key)
  location.reload()
 }catch{el('loginResult').textContent='登录失败'}
}
el('issueMember').onclick=el('createAccount').onclick=e=>{
 const persistent=e.currentTarget.id==='createAccount'
 const names=[...selected]
 if(!names.length){el('memberResult').textContent='请先选择主机';return}
 if(confirm((persistent?'长期授权给 ':'向 ')+el('memberName').value+' 授权以下主机？\n'+names.join('\n')))memberChange({Action:persistent?'create':'issue',Name:el('memberName').value,Role:el('memberRole').value,Minutes:persistent?60:Number(el('minutes').value),Hosts:names})
}
el('issued').onclose=()=>{el('memberLink').value=''}
el('closeLink').onclick=()=>el('issued').close()

let book,busyBook=false
async function changeBook(body){
 if(busyBook||!data?.Passwords)return
 busyBook=true
 const msg=el('bookNotice')
 try{
  const res=await fetch('/api/passwords',{method:body?'POST':'GET',headers:{Authorization:'Bearer '+key,'Content-Type':'application/json'},body:body?JSON.stringify(body):undefined})
  if(res.status===502)throw Error('改密结果待核对，请刷新密码簿。请勿重复改密')
  if(!res.ok)throw Error(res.status===409?'记录已变化，请刷新':'无法读写密码簿，请核对输入和文件权限')
  book=await res.json()
  el('bookRows').replaceChildren(...book.items.map(item=>{
   const line=node('div','','board-controls')
   const remove=node('button','删除')
   remove.onclick=()=>{if(confirm('删除 '+item.Host+' 的 '+item.Account+' 托管副本？'))changeBook({Action:'remove',Host:item.Host,Account:item.Account,Revision:book.revision})}
   line.append(node('strong',item.Host),node('span',item.Account),node('span',stamp(item.Changed*1000)),remove)
   if(item.CanRotate){
    const rotate=node('button','远端本人改密')
    rotate.onclick=()=>{
     const Password=el('bookSecret').value
     if(el('bookHost').value!==item.Host||el('bookUser').value!==item.Account||new TextEncoder().encode(Password).length<16){msg.textContent='请在上方填写相同主机、账户和至少 16 字节的新密码';return}
     if(confirm('更改 '+item.Host+' 上 '+item.Account+' 的系统密码并更新托管副本？')){
      el('bookSecret').value=''
      changeBook({Action:'self',Host:item.Host,Account:item.Account,Password,Revision:book.revision})
     }
    }
    line.append(rotate)
   }
   if(item.Pending){
    remove.remove()
    line.append(node('strong','改密待核对'))
    for(const [Action,label] of [['keep','保留原密码'],['accept','确认新密码']]){
     const resolve=node('button',label)
     resolve.onclick=()=>{if(confirm('已独立核对远端登录结果？'+label+'只更新本地副本。'))changeBook({Action,Host:item.Host,Account:item.Account,Revision:book.revision})}
     line.append(resolve)
    }
   }
   return line
  }))
  msg.textContent='已托管 '+book.items.length+' 个账户'
 }catch(e){book=null;msg.textContent=e.message;el('bookRows').replaceChildren()}
 finally{busyBook=false}
}
el('book').ontoggle=()=>{
 el('bookSecret').value=''
 if(el('book').open&&data?.Passwords){
  el('bookHost').replaceChildren(...data.Rows.map(r=>new Option(r.Name,r.Name)))
  changeBook()
 }
}
el('bookRefresh').onclick=()=>changeBook()
el('bookSave').onclick=()=>{
 const Host=el('bookHost').value,Account=el('bookUser').value.trim(),Password=el('bookSecret').value
 if(!Host||!Account||!Password||!book||busyBook){el('bookNotice').textContent='请核对主机、账户及密码';return}
 const existing=book.items.some(i=>i.Host===Host&&i.Account===Account)
 if(existing&&!confirm('更新 '+Host+' 的 '+Account+' 托管密码？'))return
 el('bookSecret').value=''
 changeBook({Action:existing?'rotate':'create',Host,Account,Password,Revision:book.revision})
}
