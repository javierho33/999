async function hashPw(pw, salt) {
  const key = await crypto.subtle.importKey('raw', new TextEncoder().encode(pw), 'PBKDF2', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits({name:'PBKDF2', salt, iterations:100000, hash:'SHA-256'}, key, 256);
  return btoa(String.fromCharCode(...new Uint8Array(bits)));
}
function rand(n){const a=new Uint8Array(n);crypto.getRandomValues(a);return a;}
function b64(a){return btoa(String.fromCharCode(...a));}
function unb64(s){return Uint8Array.from(atob(s),c=>c.charCodeAt(0));}
async function ensure(db){
  await db.exec("CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT UNIQUE NOT NULL, salt TEXT NOT NULL, hash TEXT NOT NULL, created_at TEXT DEFAULT CURRENT_TIMESTAMP)");
  await db.exec("CREATE TABLE IF NOT EXISTS sessions (token TEXT PRIMARY KEY, user_id INTEGER NOT NULL, created_at TEXT DEFAULT CURRENT_TIMESTAMP)");
  try { await db.exec("ALTER TABLE users ADD COLUMN is_admin INTEGER DEFAULT 0"); } catch {}
  try { await db.exec("ALTER TABLE sessions ADD COLUMN ip TEXT"); } catch {}
  try { await db.exec("ALTER TABLE sessions ADD COLUMN user_agent TEXT"); } catch {}
  try { await db.exec("ALTER TABLE sessions ADD COLUMN country TEXT"); } catch {}
  await db.exec("CREATE TABLE IF NOT EXISTS banned_ips (ip TEXT PRIMARY KEY, created_at TEXT DEFAULT CURRENT_TIMESTAMP)");
  await db.exec("CREATE TABLE IF NOT EXISTS ai_usage (day TEXT PRIMARY KEY, calls INTEGER DEFAULT 0, chars INTEGER DEFAULT 0)");
  await db.exec("CREATE TABLE IF NOT EXISTS photos (id INTEGER PRIMARY KEY AUTOINCREMENT, key TEXT UNIQUE NOT NULL, filename TEXT, uploaded_by TEXT, created_at TEXT DEFAULT CURRENT_TIMESTAMP)");
}
function json(o,status=200,headers={}){return new Response(JSON.stringify(o),{status,headers:{'Content-Type':'application/json',...headers}});}
export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (!url.pathname.startsWith('/api/')) return env.ASSETS.fetch(request);
    if (!env.DB) return json({error:'資料庫未綁定'},500);
    await ensure(env.DB);
    const db = env.DB;
    if (url.pathname === '/api/register' && request.method === 'POST') {
      const {username, password} = await request.json().catch(()=>({}));
      if (!username || !password || password.length < 6) return json({error:'用戶名必填，密碼至少 6 位'},400);
      const salt = rand(16);
      try {
        await db.prepare('INSERT INTO users (username, salt, hash) VALUES (?1, ?2, ?3)').bind(username.trim(), b64(salt), await hashPw(password, salt)).run();
      } catch { return json({error:'用戶名已被註冊'},409); }
      return json({ok:true});
    }
    if (url.pathname === '/api/login' && request.method === 'POST') {
      const ip = request.headers.get('CF-Connecting-IP') || '';
      const banned = await db.prepare('SELECT ip FROM banned_ips WHERE ip = ?1').bind(ip).first();
      if (banned) return json({error:'呢個 IP 已被封禁'},403);
      const {username, password} = await request.json().catch(()=>({}));
      const user = await db.prepare('SELECT * FROM users WHERE username = ?1').bind((username||'').trim()).first();
      if (!user || await hashPw(password||'', unb64(user.salt)) !== user.hash) return json({error:'用戶名或密碼錯誤'},401);
      const token = b64(rand(32)).replaceAll('+','-').replaceAll('/','_');
      await db.prepare('INSERT INTO sessions (token, user_id, ip, user_agent, country) VALUES (?1, ?2, ?3, ?4, ?5)').bind(token, user.id, ip, request.headers.get('User-Agent')||'', request.cf?.country||'').run();
      return json({ok:true, username:user.username},200,{'Set-Cookie':`session=${token}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=2592000`});
    }
    const cookie = request.headers.get('Cookie') || '';
    const token = (cookie.match(/session=([^;]+)/)||[])[1];
    if (url.pathname === '/api/me') {
      if (!token) return json({user:null});
      const row = await db.prepare('SELECT users.username, users.is_admin FROM sessions JOIN users ON users.id = sessions.user_id WHERE sessions.token = ?1').bind(token).first();
      return json({user: row ? row.username : null, is_admin: row ? !!row.is_admin : false});
    }
    if (url.pathname === '/api/logout' && request.method === 'POST') {
      if (token) await db.prepare('DELETE FROM sessions WHERE token = ?1').bind(token).run();
      return json({ok:true},200,{'Set-Cookie':'session=; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=0'});
    }
    async function currentUser(){
      if (!token) return null;
      return await db.prepare('SELECT users.id, users.username, users.is_admin FROM sessions JOIN users ON users.id = sessions.user_id WHERE sessions.token = ?1').bind(token).first();
    }
    if (url.pathname === '/api/admin/claim' && request.method === 'POST') {
      const me = await currentUser();
      if (!me) return json({error:'未登入'},401);
      const existing = await db.prepare('SELECT id FROM users WHERE is_admin = 1 LIMIT 1').first();
      if (existing) return json({error:'已經有管理員'},409);
      await db.prepare('UPDATE users SET is_admin = 1 WHERE id = ?1').bind(me.id).run();
      return json({ok:true});
    }
    if (url.pathname.startsWith('/api/admin/')) {
      const me = await currentUser();
      if (!me || !me.is_admin) return json({error:'冇管理員權限'},403);
      if (url.pathname === '/api/admin/users') {
        const rows = await db.prepare('SELECT id, username, is_admin, created_at FROM users ORDER BY id').all();
        return json({users: rows.results});
      }
      if (url.pathname === '/api/admin/devices') {
        const rows = await db.prepare('SELECT sessions.token, users.username, sessions.ip, sessions.country, sessions.user_agent, sessions.created_at FROM sessions JOIN users ON users.id = sessions.user_id ORDER BY sessions.created_at DESC').all();
        const bans = await db.prepare('SELECT ip, created_at FROM banned_ips ORDER BY created_at DESC').all();
        return json({devices: rows.results, banned_ips: bans.results});
      }
      if (url.pathname === '/api/admin/kick' && request.method === 'POST') {
        const {token: t} = await request.json().catch(()=>({}));
        if (t) await db.prepare('DELETE FROM sessions WHERE token = ?1').bind(t).run();
        return json({ok:true});
      }
      if (url.pathname === '/api/admin/ban-ip' && request.method === 'POST') {
        const {ip} = await request.json().catch(()=>({}));
        if (!ip) return json({error:'冇 IP'},400);
        await db.prepare('INSERT OR IGNORE INTO banned_ips (ip) VALUES (?1)').bind(ip).run();
        await db.prepare('DELETE FROM sessions WHERE ip = ?1').bind(ip).run();
        return json({ok:true});
      }
      if (url.pathname === '/api/admin/unban-ip' && request.method === 'POST') {
        const {ip} = await request.json().catch(()=>({}));
        if (ip) await db.prepare('DELETE FROM banned_ips WHERE ip = ?1').bind(ip).run();
        return json({ok:true});
      }
      if (url.pathname === '/api/admin/delete' && request.method === 'POST') {
        const {id} = await request.json().catch(()=>({}));
        if (!id || id === me.id) return json({error:'唔可以刪自己'},400);
        await db.prepare('DELETE FROM sessions WHERE user_id = ?1').bind(id).run();
        await db.prepare('DELETE FROM users WHERE id = ?1').bind(id).run();
        return json({ok:true});
      }
    }
    if (url.pathname === '/api/ai' && request.method === 'POST') {
      const me = await currentUser();
      if (!me) return json({error:'未登入'},401);
      if (!env.AI) return json({error:'AI 未綁定'},500);
      const {message} = await request.json().catch(()=>({}));
      if (!message || message.length > 30000) return json({error:'訊息必填，最多 30000 字'},400);
      try {
        const out = await env.AI.run('@cf/qwen/qwen2.5-coder-32b-instruct', {messages:[{role:'system',content:'你係編程助手，專門寫同解釋代碼，用繁體中文（香港）回答，代碼要完整可運行。'},{role:'user',content:message}], max_tokens:512});
        const reply = out.response || '';
        const day = new Date().toISOString().slice(0,10);
        await db.prepare('INSERT INTO ai_usage (day, calls, chars) VALUES (?1,1,?2) ON CONFLICT(day) DO UPDATE SET calls=calls+1, chars=chars+?2').bind(day, message.length + reply.length).run();
        const u = await db.prepare('SELECT calls, chars FROM ai_usage WHERE day=?1').bind(day).first();
        const estTokens = Math.round((u?.chars||0)/3);
        return json({reply, usage:{calls:u?.calls||0, est_tokens:estTokens, daily_free_neurons:10000}});
      } catch(e) { return json({error:'AI 暫時用唔到，可能免費額度用完'},502); }
    }
    if (url.pathname.startsWith('/api/photos')) {
      const me = await currentUser();
      if (!me) return json({error:'未登入'},401);
      if (!env.PHOTOS_KV) return json({error:'相片儲存未綁定'},500);
      if (url.pathname === '/api/photos' && request.method === 'GET') {
        const rows = await db.prepare('SELECT id, filename, uploaded_by, created_at FROM photos ORDER BY id DESC').all();
        return json({photos: rows.results, is_admin: !!me.is_admin});
      }
      if (url.pathname === '/api/photos/upload' && request.method === 'POST') {
        if (!me.is_admin) return json({error:'只有管理員可以上載'},403);
        const form = await request.formData();
        const file = form.get('file');
        if (!file) return json({error:'請揀檔案'},400);
        if (file.size > 25 * 1024 * 1024) return json({error:'檔案唔可以大過 25MB'},400);
        const key = Date.now() + '-' + Math.random().toString(36).slice(2) + '-' + file.name.replace(/[^a-zA-Z0-9._-]/g,'_');
        await env.PHOTOS_KV.put(key, await file.arrayBuffer(), {metadata:{contentType:file.type}});
        await db.prepare('INSERT INTO photos (key, filename, uploaded_by) VALUES (?1, ?2, ?3)').bind(key, file.name, me.username).run();
        return json({ok:true});
      }
      const m = url.pathname.match(/^\/api\/photos\/(\d+)$/);
      if (m && request.method === 'GET') {
        const row = await db.prepare('SELECT key FROM photos WHERE id = ?1').bind(m[1]).first();
        if (!row) return json({error:'冇呢張相'},404);
        const {value, metadata} = await env.PHOTOS_KV.getWithMetadata(row.key, {type:'arrayBuffer'});
        if (!value) return json({error:'相片檔案唔見咗'},404);
        return new Response(value, {headers:{'Content-Type': metadata?.contentType || 'image/jpeg', 'Cache-Control':'private, max-age=3600', ...(url.searchParams.get('download')?{'Content-Disposition':'attachment'}:{})}});
      }
      if (m && request.method === 'DELETE') {
        if (!me.is_admin) return json({error:'只有管理員可以刪除'},403);
        const row = await db.prepare('SELECT key FROM photos WHERE id = ?1').bind(m[1]).first();
        if (row) { await env.PHOTOS_KV.delete(row.key); await db.prepare('DELETE FROM photos WHERE id = ?1').bind(m[1]).run(); }
        return json({ok:true});
      }
    }
    return json({error:'not found'},404);
  }
};
