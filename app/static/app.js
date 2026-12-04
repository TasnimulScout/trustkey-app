let me = null;
const $ = id => document.getElementById(id);
const api = async (path, options={}) => {
  const res = await fetch('/api'+path, {credentials:'same-origin', headers:{'Content-Type':'application/json',...(options.headers||{})}, ...options});
  let data={}; try{data=await res.json()}catch(e){}
  if(!res.ok) throw new Error(data.detail || 'Request failed');
  return data;
};
function toast(msg){$('toast').textContent=msg;$('toast').classList.add('show');setTimeout(()=>$('toast').classList.remove('show'),2800)}
function err(id,e){$(id).textContent=e.message||String(e)}
async function boot(){try{let d=await api('/auth/me');me=d.user;showApp();await showPage('overview')}catch(e){$('auth').classList.remove('hidden')}}
function showApp(){$('auth').classList.add('hidden');$('app').classList.remove('hidden');$('sideName').textContent=me.name;$('sideRole').textContent=me.role.replace('_',' ').toUpperCase();$('avatar').textContent=me.name[0].toUpperCase()}
async function login(){try{let d=await api('/auth/login',{method:'POST',body:JSON.stringify({email:$('email').value,password:$('password').value})});me=d.user;showApp();showPage('overview')}catch(e){err('authError',e)}}
async function logout(){await api('/auth/logout',{method:'POST'});me=null;$('app').classList.add('hidden');$('auth').classList.remove('hidden')}
async function passkeyLogin(){try{
  const email=$('email').value.trim();
  const opts=await api('/p70/passkey/login/options',{method:'POST',body:JSON.stringify({email})});
  if(!window.SimpleWebAuthnBrowser) throw new Error('WebAuthn browser helper did not load. Check internet access or use demo password login.');
  const assertion=await SimpleWebAuthnBrowser.startAuthentication({optionsJSON:opts.publicKey});
  const d=await api('/p70/passkey/login/verify',{method:'POST',body:JSON.stringify({challenge_id:opts.challenge_id,credential:assertion})});
  me=d.user;showApp();showPage('overview');
}catch(e){err('authError',e)}}
async function refresh(){showPage(window.currentPage||'overview')}
function heading(title,sub,action=''){return `<div class="page-heading"><div><div class="eyebrow2">TRUSTKEY SECURITY WORKSPACE</div><h1>${title}</h1><p>${sub}</p></div>${action}</div>`}
function stat(label,value,icon,sub){return `<div class="stat"><div class="stat-top"><span>${label}</span><span class="stat-icon">${icon}</span></div><strong>${value}</strong><small>${sub}</small></div>`}
function pill(level){return `<span class="pill ${String(level).toLowerCase()}">${level}</span>`}
function canReview(){return ['identity_admin','security_reviewer'].includes(me.role)}
async function showPage(page){
 window.currentPage=page;
 document.querySelectorAll('.nav').forEach(n=>n.classList.toggle('active',n.dataset.page===page));
 const titles={overview:'Overview',passkeys:'Passkey management',sessions:'Active sessions',risk:'Login risk analysis',recovery:'Recovery requests',links:'Account linking',audit:'Audit log',policy:'Organization policy'};
 $('pageTitle').textContent=titles[page]||'Overview';
 const c=$('content'); c.innerHTML='<div class="panel">Loading workspace data…</div>';
 try{
  if(page==='overview') await overview(c);
  if(page==='passkeys') await passkeys(c);
  if(page==='sessions') await sessions(c);
  if(page==='risk') await risk(c);
  if(page==='recovery') await recovery(c);
  if(page==='links') await links(c);
  if(page==='audit') await audit(c);
  if(page==='policy') await policy(c);
 }catch(e){c.innerHTML=`<div class="panel"><div class="error">${e.message}</div></div>`}
}
async function overview(c){
 const d=await api('/dashboard');
 c.innerHTML=heading('Security overview','A live view of identity activity and account protection.')+
 `<div class="stats">${stat('Registered users',d.users,'♙','Organization accounts')}${stat('Active sessions',d.active_sessions,'◷','Not revoked')}${stat('Registered passkeys',d.passkeys,'⌑','Active credentials')}${stat('High-risk events',d.high_risk_events,'⌁','Advisory indicators')}</div>
 <div class="grid2"><div class="panel"><div class="panel-head"><h3>Recent security events</h3><span class="panel-sub">LATEST ACTIVITY</span></div>${d.recent_events.length?d.recent_events.map(e=>`<div class="event"><span class="event-dot ${e.risk_level==='High'?'high':''}"></span><div class="event-main"><b>${e.event_type.replaceAll('-',' ')}</b><small>${new Date(e.created_at).toLocaleString()} ${e.synthetic?'· Synthetic demo event':''}</small></div>${pill(e.risk_level)}</div>`).join(''):'<div class="empty">No events yet</div>'}</div>
 <div><div class="panel"><div class="panel-head"><h3>Identity operations</h3><span class="panel-sub">PENDING ITEMS</span></div><div class="event"><div class="event-main"><b>Recovery requests</b><small>Human approval required</small></div><strong>${d.pending_recovery}</strong></div><div class="event"><div class="event-main"><b>Account-link requests</b><small>Administrator review</small></div><strong>${d.pending_links}</strong></div></div>
 <div class="panel"><h3>Quick actions</h3><div class="hero-actions" style="margin-top:15px"><button class="btn-sm" onclick="showPage('passkeys')">Manage passkeys</button><button class="btn-sm" onclick="showPage('sessions')">View sessions</button><button class="btn-sm" onclick="showPage('recovery')">Recovery workflow</button></div><div class="notice">Risk scores are advisory signals. WebAuthn verification remains deterministic and independent.</div></div></div></div>`;
}
async function passkeys(c){
 const rows=await api('/p70/passkeys');
 c.innerHTML=heading('Passkey management','Register and revoke device-bound credentials.',`<button class="primary" onclick="enroll()">＋ Register a passkey</button>`)+
 `<div class="notice">Passkeys use the browser's WebAuthn API. Use localhost or a correctly configured HTTPS origin. Your device may ask for biometrics, PIN, or a security key.</div><div class="panel"><div class="panel-head"><h3>Your registered credentials</h3><span class="panel-sub">${rows.length} ACTIVE</span></div>${rows.length?`<div class="table-wrap"><table><thead><tr><th>DEVICE</th><th>REGISTERED</th><th>SIGN COUNT</th><th></th></tr></thead><tbody>${rows.map(r=>`<tr><td><b>${r.device_name}</b></td><td>${new Date(r.created_at).toLocaleString()}</td><td>${r.sign_count}</td><td><button class="btn-sm btn-danger" onclick="revokePasskey('${r.id}')">Revoke</button></td></tr>`).join('')}</tbody></table></div>`:'<div class="empty">No passkeys registered. Register one to enable passkey login.</div>'}</div>`;
}
async function enroll(){try{
 const opts=await api('/p70/passkey/register/options',{method:'POST',body:'{}'});
 if(!window.SimpleWebAuthnBrowser)throw new Error('WebAuthn browser helper unavailable.');
 const credential=await SimpleWebAuthnBrowser.startRegistration({optionsJSON:opts.publicKey});
 await api('/p70/passkey/register/verify',{method:'POST',body:JSON.stringify({challenge_id:opts.challenge_id,credential})});
 toast('Passkey registered successfully');showPage('passkeys');
 }catch(e){toast(e.message)}}
async function revokePasskey(id){if(!confirm('Revoke this passkey?'))return;try{await api('/p70/passkeys/'+id,{method:'DELETE'});toast('Passkey revoked');showPage('passkeys')}catch(e){toast(e.message)}}
async function sessions(c){
 const rows=await api('/p70/sessions');
 c.innerHTML=heading('Session management','Review active devices and revoke sessions you no longer trust.')+`<div class="panel"><div class="panel-head"><h3>Account sessions</h3><span class="panel-sub">${rows.filter(x=>!x.revoked).length} ACTIVE</span></div>${rows.length?`<div class="table-wrap"><table><thead><tr><th>DEVICE / BROWSER</th><th>CREATED</th><th>EXPIRES</th><th>SOURCE</th><th>STATUS</th><th></th></tr></thead><tbody>${rows.map(s=>`<tr><td>${s.user_agent.slice(0,55)} ${s.current?'· Current':''}</td><td>${new Date(s.created_at).toLocaleString()}</td><td>${new Date(s.expires_at).toLocaleString()}</td><td>${s.source}</td><td>${s.revoked?pill('Revoked'):pill('Active')}</td><td>${!s.revoked?`<button class="btn-sm btn-danger" onclick="revokeSession('${s.id}')">Revoke</button>`:''}</td></tr>`).join('')}</tbody></table></div>`:'<div class="empty">No sessions found.</div>'}</div>`;
}
async function revokeSession(id){try{await api('/p70/sessions/'+id,{method:'DELETE'});toast('Session revoked');showPage('sessions')}catch(e){toast(e.message)}}
async function risk(c){
 if(!canReview()){c.innerHTML=heading('Login risk analysis','Advisory risk signals for authorized security staff.')+'<div class="panel">Your role does not have permission to inspect organization-wide risk events.</div>';return}
 const rows=await api('/p70/risk/events');
 c.innerHTML=heading('Login risk analysis','Explainable, advisory indicators — never a substitute for cryptographic verification.',`<button class="primary" onclick="synthetic()">＋ Generate demo event</button>`)+`<div class="notice">Synthetic demo events are clearly labelled. The baseline uses transparent indicators such as new-device context, automation-like user agents, and repeated failures. It does not make authentication or recovery decisions.</div><div class="panel"><div class="panel-head"><h3>Risk events</h3><span class="panel-sub">${rows.length} EVENTS</span></div>${rows.length?`<div class="table-wrap"><table><thead><tr><th>EVENT</th><th>RISK</th><th>SCORE</th><th>REASONS</th><th>TYPE</th><th>DATE</th></tr></thead><tbody>${rows.map(r=>`<tr><td><b>${r.event_type}</b></td><td>${pill(r.risk_level)}</td><td>${r.risk_score}/100</td><td>${r.reasons.join('; ')}</td><td>${r.synthetic?'Synthetic':'Observed'}</td><td>${new Date(r.created_at).toLocaleString()}</td></tr>`).join('')}</tbody></table></div>`:'<div class="empty">No risk events yet.</div>'}</div>`;
}
async function synthetic(){try{await api('/demo/synthetic-event',{method:'POST',body:'{}'});toast('Synthetic event generated');showPage('risk')}catch(e){toast(e.message)}}
async function recovery(c){
 const rows=await api('/p70/recovery');
 c.innerHTML=heading('Recovery requests','Recovery is a human-reviewed workflow. Behavioural AI cannot approve identity recovery.')+
 `<div class="grid2"><div class="panel"><h3>Submit a recovery request</h3><div class="field"><label>Reason</label><textarea id="recReason" placeholder="Explain why you need account recovery…"></textarea></div><div class="field"><label>Evidence reference (optional)</label><input id="recEvidence" value="manual-review"></div><button class="primary" onclick="submitRecovery()">Submit for review</button></div><div class="panel"><h3>Recovery safeguards</h3><div class="notice">Approval is restricted to Identity Administrators and Security Reviewers. An approved request revokes the user's active sessions and registered passkeys so the account can be re-enrolled under the organization's separately reviewed recovery policy.</div></div></div>
 <div class="panel"><div class="panel-head"><h3>Requests</h3><span class="panel-sub">${rows.length} TOTAL</span></div>${rows.length?`<div class="table-wrap"><table><thead><tr><th>REQUEST</th><th>USER</th><th>REASON</th><th>STATUS</th><th></th></tr></thead><tbody>${rows.map(r=>`<tr><td>${r.id.slice(0,8)}</td><td>${r.user_id.slice(0,8)}</td><td>${r.reason}</td><td>${pill(r.status)}</td><td>${canReview()&&r.status==='pending'?`<button class="btn-sm" onclick="reviewItem('recovery','${r.id}',${r.version},'approved')">Approve</button> <button class="btn-sm btn-danger" onclick="reviewItem('recovery','${r.id}',${r.version},'rejected')">Reject</button>`:''}</td></tr>`).join('')}</tbody></table></div>`:'<div class="empty">No recovery requests.</div>'}</div>`;
}
async function submitRecovery(){try{await api('/p70/recovery',{method:'POST',body:JSON.stringify({reason:$('recReason').value,evidence_ref:$('recEvidence').value})});toast('Recovery request submitted');showPage('recovery')}catch(e){toast(e.message)}}
async function links(c){
 const rows=await api('/p70/account-links');
 c.innerHTML=heading('Account linking','Request and review links between identities. Approval does not automatically merge accounts.')+
 `<div class="panel"><h3>New account-link request</h3><div class="form-row"><div class="field"><label>Target account email</label><input id="linkEmail" type="email" placeholder="another-account@example.com"></div><div class="field"><label>Reason</label><input id="linkReason" placeholder="Why should these accounts be linked?"></div></div><button class="primary" onclick="submitLink()">Submit request</button></div>
 <div class="panel"><div class="panel-head"><h3>Linking requests</h3><span class="panel-sub">${rows.length} TOTAL</span></div>${rows.length?`<div class="table-wrap"><table><thead><tr><th>REQUEST</th><th>REQUESTER</th><th>TARGET EMAIL</th><th>REASON</th><th>STATUS</th><th></th></tr></thead><tbody>${rows.map(r=>`<tr><td>${r.id.slice(0,8)}</td><td>${r.requester_id.slice(0,8)}</td><td>${r.target_email}</td><td>${r.reason}</td><td>${pill(r.status)}</td><td>${canReview()&&r.status==='pending'?`<button class="btn-sm" onclick="reviewItem('account-links','${r.id}',${r.version},'approved')">Approve</button> <button class="btn-sm btn-danger" onclick="reviewItem('account-links','${r.id}',${r.version},'rejected')">Reject</button>`:''}</td></tr>`).join('')}</tbody></table></div>`:'<div class="empty">No account-link requests.</div>'}</div>`;
}
async function submitLink(){try{await api('/p70/account-links',{method:'POST',body:JSON.stringify({target_email:$('linkEmail').value,reason:$('linkReason').value})});toast('Account-link request submitted');showPage('links')}catch(e){toast(e.message)}}
async function reviewItem(kind,id,version,decision){let reason=prompt('Review reason (required):');if(!reason)return;try{await api(`/p70/${kind}/${id}/review`,{method:'POST',body:JSON.stringify({decision,reason,expected_version:version})});toast('Review decision saved');showPage(kind==='recovery'?'recovery':'links')}catch(e){toast(e.message)}}
async function audit(c){
 if(!canReview()){c.innerHTML=heading('Audit log','Trace important identity and security operations.')+'<div class="panel">Your role cannot inspect organization-wide audit logs.</div>';return}
 const rows=await api('/p70/audit-logs');
 c.innerHTML=heading('Audit log','A chronological record of important identity and administrative actions.')+`<div class="panel"><div class="panel-head"><h3>Recorded actions</h3><span class="panel-sub">LATEST 200</span></div>${rows.length?`<div class="table-wrap"><table><thead><tr><th>ACTION</th><th>ACTOR</th><th>RESOURCE</th><th>DETAILS</th><th>TIME</th></tr></thead><tbody>${rows.map(r=>`<tr><td><b>${r.action}</b></td><td>${r.actor_id||'System'}</td><td>${r.resource_type}</td><td>${JSON.stringify(r.details)}</td><td>${new Date(r.created_at).toLocaleString()}</td></tr>`).join('')}</tbody></table></div>`:'<div class="empty">No audit events.</div>'}</div>`;
}
async function policy(c){
 if(me.role!=='identity_admin'){c.innerHTML=heading('Organization policy','Configure approved authentication controls.')+'<div class="panel">Only an Identity Administrator can edit policy.</div>';return}
 const p=await api('/organization/policy');
 c.innerHTML=heading('Organization policy','Set bounded session and authentication requirements.')+`<div class="panel" style="max-width:700px"><div class="field"><label>Session lifetime (hours)</label><input id="polHours" type="number" min="1" max="72" value="${p.session_hours}"></div><div class="field"><label>Require step-up on high risk</label><select id="polStep"><option value="true" ${p.step_up_on_high_risk?'selected':''}>Enabled</option><option value="false" ${!p.step_up_on_high_risk?'selected':''}>Disabled</option></select></div><div class="field"><label>Require WebAuthn user verification</label><select id="polUv"><option value="true" ${p.require_user_verification?'selected':''}>Required</option><option value="false" ${!p.require_user_verification?'selected':''}>Not required</option></select></div><button class="primary" onclick="savePolicy()">Save policy</button><div class="notice">Policy values are persisted. This MVP requires user verification in its WebAuthn verification flow; review implementation before changing that requirement for production.</div></div>`;
}
async function savePolicy(){try{await api('/organization/policy',{method:'PATCH',body:JSON.stringify({session_hours:Number($('polHours').value),step_up_on_high_risk:$('polStep').value==='true',require_user_verification:$('polUv').value==='true'})});toast('Policy updated')}catch(e){toast(e.message)}}
boot();
