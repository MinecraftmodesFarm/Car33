'use strict';
const http=require('http'),crypto=require('crypto'),{Pool}=require('pg');
const ADMIN_LOGIN=(process.env.ADMIN_LOGIN||'hytern').toLowerCase(), ADMIN_PASSWORD=process.env.ADMIN_PASSWORD||'';
const URL_DB=process.env.DATABASE_URL||'';
const pool=URL_DB?new Pool({connectionString:URL_DB,max:5,ssl:/render\.com/.test(URL_DB)?{rejectUnauthorized:false}:false}):null;
if(pool)pool.on('error',e=>console.error('db',e.message));
const q=(s,a)=>pool.query(s,a).then(r=>r.rows);
const DAY=864e5, TIERS=['free','premium','max'];
const DEFAULTS={limit_free:10,limit_premium:60,limit_max:500,giveaway:true,giveaway_days:3,registration:true,maintenance:false,announce:''};
let CFG={...DEFAULTS};

async function init(){
  await q(`CREATE TABLE IF NOT EXISTS users(id serial PRIMARY KEY,login text UNIQUE NOT NULL,nick text NOT NULL,pass text NOT NULL,role text NOT NULL DEFAULT 'user',
    tier text NOT NULL DEFAULT 'free',tier_until bigint,banned boolean NOT NULL DEFAULT false,ban_reason text,ban_until bigint,quota int,used int NOT NULL DEFAULT 0,used_day text,
    offer_until bigint,offer_state text,note text,created bigint NOT NULL,seen bigint)`);
  await q(`CREATE TABLE IF NOT EXISTS sessions(hash text PRIMARY KEY,user_id int REFERENCES users(id) ON DELETE CASCADE,expires bigint NOT NULL)`);
  await q(`CREATE TABLE IF NOT EXISTS codes(code text PRIMARY KEY,tier text NOT NULL,days int NOT NULL,max_uses int NOT NULL,uses int NOT NULL DEFAULT 0,created bigint NOT NULL)`);
  await q(`CREATE TABLE IF NOT EXISTS redeemed(code text,user_id int REFERENCES users(id) ON DELETE CASCADE,PRIMARY KEY(code,user_id))`);
  await q(`CREATE TABLE IF NOT EXISTS events(id serial PRIMARY KEY,user_id int REFERENCES users(id) ON DELETE CASCADE,kind text NOT NULL,data jsonb NOT NULL,seen boolean NOT NULL DEFAULT false,created bigint NOT NULL)`);
  await q(`CREATE TABLE IF NOT EXISTS log(id serial PRIMARY KEY,at bigint NOT NULL,text text NOT NULL)`);
  await q(`CREATE TABLE IF NOT EXISTS config(k text PRIMARY KEY,v jsonb NOT NULL)`);
  for(const r of await q('SELECT k,v FROM config'))CFG[r.k]=r.v;
  if(ADMIN_PASSWORD){ // пароль админа берётся только из переменной окружения
    await q(`INSERT INTO users(login,nick,pass,role,tier,created) VALUES($1,$1,$2,'admin','max',$3)
      ON CONFLICT(login) DO UPDATE SET pass=$2,role='admin',tier='max',tier_until=NULL,banned=false`,[ADMIN_LOGIN,await hashPass(ADMIN_PASSWORD),Date.now()]);
  }
}
const scrypt=(p,s)=>new Promise((ok,no)=>crypto.scrypt(p,s,32,(e,k)=>e?no(e):ok(k)));
async function hashPass(p){const s=crypto.randomBytes(16);return s.toString('hex')+':'+(await scrypt(p,s)).toString('hex');}
async function checkPass(p,h){const[s,k]=h.split(':');return crypto.timingSafeEqual(Buffer.from(k,'hex'),await scrypt(p,Buffer.from(s,'hex')));}
const sha=s=>crypto.createHash('sha256').update(s).digest('hex');
const hits=new Map();
function limit(key,max,ms){const n=Date.now(),a=(hits.get(key)||[]).filter(t=>n-t<ms);if(a.length>=max)throw E(429,'Слишком много попыток. Подожди немного.');a.push(n);hits.set(key,a);}
setInterval(()=>hits.clear(),36e5).unref();
const E=(status,msg)=>Object.assign(new Error(msg),{status});
const today=()=>new Date(Date.now()+2*36e5).toISOString().slice(0,10);
const log=t=>q('INSERT INTO log(at,text) VALUES($1,$2)',[Date.now(),t]);
const event=(uid,kind,data)=>q('INSERT INTO events(user_id,kind,data,created) VALUES($1,$2,$3,$4)',[uid,kind,data,Date.now()]);
const int=(v,min,max)=>{const n=Math.round(Number(v));if(!Number.isFinite(n))throw E(400,'Нужно число');return Math.min(max,Math.max(min,n));};

// актуальное состояние: просроченные подписки и баны снимаются сами
function view(u){
  const now=Date.now(), expired=u.tier_until&&Number(u.tier_until)<now, tier=u.role==='admin'?'max':expired?'free':u.tier;
  const banned=u.banned&&!(u.ban_until&&Number(u.ban_until)<now);
  const quota=u.quota??CFG['limit_'+tier], used=u.used_day===today()?u.used:0, unlimited=u.role==='admin';
  return {id:u.id,login:u.login,nick:u.nick,role:u.role,tier,tierUntil:expired?null:u.tier_until&&Number(u.tier_until),banned,banReason:banned?u.ban_reason:null,banUntil:banned&&u.ban_until?Number(u.ban_until):null,
    quota,used,unlimited,left:unlimited?100:quota?Math.max(0,Math.round(100*(quota-used)/quota)):0,note:u.note,created:Number(u.created),seen:u.seen&&Number(u.seen),customQuota:u.quota!=null};
}
async function me(u){
  const v=view(u);delete v.note;
  v.events=await q('SELECT id,kind,data FROM events WHERE user_id=$1 AND NOT seen ORDER BY id LIMIT 10',[u.id]);
  v.offer=CFG.giveaway&&u.offer_state===null&&Number(u.offer_until)>Date.now()?{until:Number(u.offer_until),days:CFG.giveaway_days}:null;
  v.announce=CFG.announce;v.maintenance=CFG.maintenance&&u.role!=='admin';v.now=Date.now();
  return v;
}
async function session(u){const t=crypto.randomBytes(32).toString('hex');await q('DELETE FROM sessions WHERE expires<$1',[Date.now()]);await q('INSERT INTO sessions VALUES($1,$2,$3)',[sha(t),u.id,Date.now()+30*DAY]);return t;}
async function auth(req){
  const t=(req.headers.authorization||'').replace(/^Bearer /,'');
  const[u]=t?await q('SELECT u.* FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.hash=$1 AND s.expires>$2',[sha(t),Date.now()]):[];
  if(!u)throw E(401,'Войди в аккаунт заново');return u;
}
function alive(u){const v=view(u);if(v.banned)throw E(403,'Аккаунт заморожен');if(CFG.maintenance&&u.role!=='admin')throw E(503,'Идут технические работы');return v;}

// подписка складывается, если тариф тот же; более высокий тариф не понижается кодом
async function grant(u,tier,days){
  const now=Date.now(),v=view(u),rank=t=>TIERS.indexOf(t);
  if(rank(tier)<rank(v.tier))throw E(400,'У тебя уже тариф выше. Код не потрачен.');
  if(v.tier===tier&&tier!=='free'&&!v.tierUntil)throw E(400,'Этот тариф у тебя уже навсегда. Код не потрачен.');
  const from=v.tier===tier&&v.tierUntil?v.tierUntil:now, until=days>0?from+days*DAY:null;
  await q('UPDATE users SET tier=$2,tier_until=$3 WHERE id=$1',[u.id,tier,until]);
}
async function redeem(u,raw){
  const code=String(raw||'').trim().toUpperCase();
  const[c]=await q('SELECT * FROM codes WHERE code=$1',[code]);
  if(!c)throw E(404,'Такого кода нет');
  const[dup]=await q('SELECT 1 AS x FROM redeemed WHERE code=$1 AND user_id=$2',[code,u.id]);
  if(dup)throw E(400,'Ты уже вводил этот код');
  const[taken]=await q('UPDATE codes SET uses=uses+1 WHERE code=$1 AND uses<max_uses RETURNING code',[code]);
  if(!taken)throw E(400,'Код уже закончился');
  try{await grant(u,c.tier,c.days);}catch(e){await q('UPDATE codes SET uses=uses-1 WHERE code=$1',[code]);throw e;}
  await q('INSERT INTO redeemed VALUES($1,$2) ON CONFLICT DO NOTHING',[code,u.id]);
  await event(u.id,'won',{tier:c.tier,days:c.days,by:'code'});await log(`${u.nick} активировал код ${code}`);
}

const routes={
  'POST /api/register':async(b,req,ip)=>{
    limit('reg:'+ip,5,36e5);
    if(!CFG.registration)throw E(403,'Регистрация временно закрыта');
    const nick=String(b.login||'').trim(),login=nick.toLowerCase(),pass=String(b.password||'');
    if(!/^[a-zа-яё0-9_.\- ]{3,24}$/i.test(nick))throw E(400,'Ник: 3–24 символа, буквы, цифры, _ . -');
    if(pass.length<5||pass.length>100)throw E(400,'Пароль: минимум 5 символов');
    if(login===ADMIN_LOGIN)throw E(400,'Этот ник занят');
    const now=Date.now();
    const[u]=await q('INSERT INTO users(login,nick,pass,offer_until,created) VALUES($1,$2,$3,$4,$5) ON CONFLICT(login) DO NOTHING RETURNING *',[login,nick,await hashPass(pass),CFG.giveaway?now+CFG.giveaway_days*DAY:null,now]);
    if(!u)throw E(400,'Этот ник занят');
    await log('Регистрация: '+nick);
    let codeError=null;
    if(String(b.code||'').trim()){try{limit('code:'+ip,20,36e5);await redeem(u,b.code);}catch(e){if(!e.status)throw e;codeError=e.message;}}
    const[fresh]=await q('SELECT * FROM users WHERE id=$1',[u.id]);
    return {token:await session(u),me:await me(fresh),codeError};
  },
  'POST /api/login':async(b,req,ip)=>{
    const login=String(b.login||'').trim().toLowerCase(),pass=String(b.password||'').slice(0,100);
    limit(`login:${ip}:${login}`,5,9e5);limit('ip:'+ip,30,9e5);
    const[u]=await q('SELECT * FROM users WHERE login=$1',[login]);
    if(u&&u.role==='admin')limit('admin',30,36e5);
    if(!u||!await checkPass(pass,u.pass))throw E(401,'Неверный ник или пароль');
    hits.delete(`login:${ip}:${login}`);
    await q('UPDATE users SET seen=$2 WHERE id=$1',[u.id,Date.now()]);
    return {token:await session(u),me:await me(u)};
  },
  'POST /api/logout':async(b,req)=>{await q('DELETE FROM sessions WHERE hash=$1',[sha((req.headers.authorization||'').slice(7))]);return {};},
  'GET /api/me':async(b,req)=>{const u=await auth(req);await q('UPDATE users SET seen=$2 WHERE id=$1',[u.id,Date.now()]);return {me:await me(u)};},
  'POST /api/use':async(b,req)=>{
    const u=await auth(req),v=alive(u),d=today();
    if(!v.unlimited){
      const[r]=await q(`UPDATE users SET used=CASE WHEN used_day=$2 THEN used+1 ELSE 1 END,used_day=$2 WHERE id=$1 AND (CASE WHEN used_day=$2 THEN used ELSE 0 END)<$3 RETURNING id`,[u.id,d,v.quota]);
      if(!r)return {ok:false,me:await me(u)};
    }
    const[f]=await q('SELECT * FROM users WHERE id=$1',[u.id]);return {ok:true,me:await me(f)};
  },
  'POST /api/redeem':async(b,req,ip)=>{const u=await auth(req);alive(u);limit('code:'+ip,20,36e5);await redeem(u,b.code);const[f]=await q('SELECT * FROM users WHERE id=$1',[u.id]);return {me:await me(f)};},
  'POST /api/offer':async(b,req)=>{
    const u=await auth(req);alive(u);
    if(!CFG.giveaway)throw E(400,'Раздача закончилась');
    const[r]=await q('UPDATE users SET offer_state=$2 WHERE id=$1 AND offer_state IS NULL AND offer_until>$3 RETURNING *',[u.id,b.accept?'taken':'declined',Date.now()]);
    if(!r)throw E(400,'Раздача уже недоступна');
    if(b.accept&&view(r).tier==='free'){await grant(r,'premium',CFG.giveaway_days);await event(u.id,'won',{tier:'premium',days:CFG.giveaway_days,by:'offer'});}
    const[f]=await q('SELECT * FROM users WHERE id=$1',[u.id]);return {me:await me(f)};
  },
  'POST /api/seen':async(b,req)=>{const u=await auth(req);await q('UPDATE events SET seen=true WHERE user_id=$1 AND id=ANY($2::int[])',[u.id,(b.ids||[]).map(Number).filter(Number.isInteger)]);return {};},
  'POST /api/password':async(b,req,ip)=>{
    const u=await auth(req);limit('pw:'+ip,5,9e5);
    if(u.role==='admin')throw E(400,'Пароль админа меняется в настройках Render (ADMIN_PASSWORD)');
    if(!await checkPass(String(b.old||''),u.pass))throw E(400,'Старый пароль неверный');
    if(String(b.password||'').length<5)throw E(400,'Пароль: минимум 5 символов');
    await q('UPDATE users SET pass=$2 WHERE id=$1',[u.id,await hashPass(String(b.password))]);return {};
  },
  'GET /api/admin/data':async(b,req)=>{
    await admin(req);
    const users=(await q('SELECT * FROM users ORDER BY created DESC LIMIT 2000')).map(view);
    const codes=(await q('SELECT * FROM codes ORDER BY created DESC LIMIT 500')).map(c=>({...c,created:Number(c.created)}));
    const logs=(await q('SELECT at,text FROM log ORDER BY id DESC LIMIT 150')).map(l=>({at:Number(l.at),text:l.text}));
    return {users,codes,logs,config:CFG,now:Date.now()};
  },
  'POST /api/admin/users':async(b,req)=>{
    const a=await admin(req);
    const all=b.all===true, ids=(b.ids||[]).map(Number).filter(Number.isInteger);
    const list=all?await q("SELECT * FROM users WHERE role<>'admin'"):await q('SELECT * FROM users WHERE id=ANY($1::int[])',[ids]);
    if(!list.length)throw E(400,'Никто не выбран');
    for(const u of list){
      const id=u.id, self=id===a.id;
      switch(b.action){
        case 'grant':{if(!TIERS.includes(b.tier))throw E(400,'Нет такого тарифа');if(u.role==='admin')break;const days=int(b.days??0,0,3650);
          await q('UPDATE users SET tier=$2,tier_until=$3 WHERE id=$1',[id,b.tier,b.tier!=='free'&&days?Date.now()+days*DAY:null]);
          if(b.tier!=='free')await event(id,'won',{tier:b.tier,days,by:'admin'});break;}
        case 'ban':{if(self||u.role==='admin')break;const h=int(b.hours??0,0,87600);await q('UPDATE users SET banned=true,ban_reason=$2,ban_until=$3 WHERE id=$1',[id,String(b.reason||'').slice(0,200),h?Date.now()+h*36e5:null]);break;}
        case 'unban':await q('UPDATE users SET banned=false,ban_reason=NULL,ban_until=NULL WHERE id=$1',[id]);break;
        case 'reset':await q('UPDATE users SET used=0 WHERE id=$1',[id]);break;
        case 'quota':await q('UPDATE users SET quota=$2 WHERE id=$1',[id,b.quota===''||b.quota==null?null:int(b.quota,0,1e6)]);break;
        case 'left':{const v=view(u),p=int(b.percent,1,100);await q('UPDATE users SET used=$2,used_day=$3 WHERE id=$1',[id,v.quota-Math.round(v.quota*p/100),today()]);break;}
        case 'message':await event(id,'message',{text:String(b.text||'').slice(0,500)});break;
        case 'offer':await q('UPDATE users SET offer_state=NULL,offer_until=$2 WHERE id=$1',[id,Date.now()+CFG.giveaway_days*DAY]);break;
        case 'note':await q('UPDATE users SET note=$2 WHERE id=$1',[id,String(b.text||'').slice(0,300)]);break;
        case 'password':if(u.role==='admin')break;if(String(b.password||'').length<5)throw E(400,'Пароль: минимум 5 символов');await q('UPDATE users SET pass=$2 WHERE id=$1',[id,await hashPass(String(b.password))]);await q('DELETE FROM sessions WHERE user_id=$1',[id]);break;
        case 'kick':if(!self)await q('DELETE FROM sessions WHERE user_id=$1',[id]);break;
        case 'delete':if(u.role!=='admin')await q('DELETE FROM users WHERE id=$1',[id]);break;
        default:throw E(400,'Неизвестное действие');
      }
    }
    await log(`Админ: ${b.action} → ${all?'все ('+list.length+')':list.map(u=>u.nick).slice(0,10).join(', ')}`);
    return {count:list.length};
  },
  'POST /api/admin/codes':async(b,req)=>{
    await admin(req);
    if(b.remove){await q('DELETE FROM codes WHERE code=$1',[String(b.remove)]);return {};}
    if(!TIERS.slice(1).includes(b.tier))throw E(400,'Выбери Premium или MAX');
    const n=int(b.count||1,1,100),days=int(b.days||0,0,3650),uses=int(b.uses||1,1,100000),custom=String(b.custom||'').trim().toUpperCase(),made=[];
    if(custom&&!/^[A-ZА-ЯЁ0-9\-_]{3,30}$/.test(custom))throw E(400,'Свой код: 3–30 букв, цифр, дефис');
    for(let i=0;i<(custom?1:n);i++){
      const code=custom||'AG-'+(b.tier==='max'?'MAX':'PRE')+'-'+crypto.randomBytes(4).toString('hex').toUpperCase()+'-'+crypto.randomBytes(4).toString('hex').toUpperCase();
      const[r]=await q('INSERT INTO codes(code,tier,days,max_uses,created) VALUES($1,$2,$3,$4,$5) ON CONFLICT DO NOTHING RETURNING code',[code,b.tier,days,uses,Date.now()]);
      if(!r)throw E(400,'Такой код уже есть');made.push(code);
    }
    await log(`Админ создал кодов: ${made.length} (${b.tier}, ${days||'∞'} дн.)`);return {made};
  },
  'POST /api/admin/config':async(b,req)=>{
    await admin(req);
    for(const k of Object.keys(DEFAULTS)){
      if(!(k in b))continue;
      const v=typeof DEFAULTS[k]==='boolean'?!!b[k]:typeof DEFAULTS[k]==='number'?int(b[k],k==='giveaway_days'?1:0,k==='giveaway_days'?365:1e6):String(b[k]).slice(0,300);
      CFG[k]=v;await q('INSERT INTO config VALUES($1,$2) ON CONFLICT(k) DO UPDATE SET v=$2',[k,JSON.stringify(v)]);
    }
    await log('Админ изменил настройки');return {config:CFG};
  },
};
async function admin(req){const u=await auth(req);if(u.role!=='admin')throw E(403,'Только для админа');return u;}

let ready=false,page=null,pageGz=null;
try{page=require('fs').readFileSync(require('path').join(__dirname,'public','index.html'));pageGz=require('zlib').gzipSync(page);}catch{console.warn('Нет public/index.html');}
const server=http.createServer(async(req,res)=>{
  const send=(s,o)=>{res.writeHead(s,{'Content-Type':'application/json; charset=utf-8','Access-Control-Allow-Origin':'*','Access-Control-Allow-Headers':'Content-Type, Authorization','Access-Control-Allow-Methods':'GET, POST, OPTIONS','Cache-Control':'no-store','X-Content-Type-Options':'nosniff'});res.end(JSON.stringify(o));};
  try{
    if(req.method==='OPTIONS')return send(204,{});
    const path=req.url.split('?')[0];
    if(req.method==='GET'&&(path==='/'||path==='/app')&&page){const gz=/gzip/.test(req.headers['accept-encoding']||'');res.writeHead(200,{'Content-Type':'text/html; charset=utf-8','Cache-Control':'no-cache','Vary':'Accept-Encoding',...(gz?{'Content-Encoding':'gzip'}:{})});return res.end(gz?pageGz:page);}
    if(path==='/health')return send(200,{app:'antigoss',db:ready,admin:!!ADMIN_PASSWORD});
    const h=routes[req.method+' '+path];if(!h)throw E(404,'Не найдено');
    if(!ready)throw E(503,'Сервер ещё не подключён к базе');
    let body='';for await(const c of req){body+=c;if(body.length>2e4)throw E(413,'Слишком большой запрос');}
    let b={};try{b=body?JSON.parse(body):{};}catch{throw E(400,'Плохой запрос');}
    const ip=String(req.headers['x-forwarded-for']||req.socket.remoteAddress).split(',')[0].trim();
    send(200,await h(b||{},req,ip));
  }catch(e){if(!e.status)console.error(e);send(e.status||500,{error:e.status?e.message:'Ошибка сервера'});}
});
server.listen(process.env.PORT||3000,async()=>{
  if(!pool)return console.log('DATABASE_URL не задан');
  for(;;){try{await init();ready=true;console.log('База готова');break;}catch(e){console.error('Нет базы:',e.message);await new Promise(r=>setTimeout(r,5000));}}
});
