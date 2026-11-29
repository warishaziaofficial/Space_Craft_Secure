// ===== 1. STARFIELD (canvas) =====
const canvas = document.getElementById('stars');
const ctx = canvas.getContext('2d');
let W, H, stars = [], shooters = [], mx = 0, my = 0;

function resize() {
  W = canvas.width = window.innerWidth;
  H = canvas.height = window.innerHeight;
  const count = Math.min(260, Math.floor((W * H) / 6500));
  stars = Array.from({ length: count }, () => ({
    x: Math.random() * W,
    y: Math.random() * H,
    r: Math.random() * 1.5 + 0.2,
    depth: Math.random() * 0.9 + 0.1,
    tw: Math.random() * Math.PI * 2,
  }));
}
window.addEventListener('resize', resize);
window.addEventListener('mousemove', (e) => {
  mx = (e.clientX / W - 0.5) * 2;
  my = (e.clientY / H - 0.5) * 2;
});
resize();

function spawnShooter() {
  shooters.push({ x: Math.random() * W, y: Math.random() * H * 0.5, vx: 9 + Math.random() * 5, vy: 4 + Math.random() * 3, life: 1 });
}
setInterval(() => { if (Math.random() < 0.7) spawnShooter(); }, 2800);

function draw() {
  ctx.clearRect(0, 0, W, H);
  for (const s of stars) {
    s.tw += 0.03;
    s.y += s.depth * 0.12;                       // slow drift down
    if (s.y > H) { s.y = 0; s.x = Math.random() * W; }
    const px = s.x - mx * s.depth * 18;          // parallax with mouse
    const py = s.y - my * s.depth * 18;
    ctx.globalAlpha = 0.5 + Math.sin(s.tw) * 0.4;
    ctx.fillStyle = '#fff';
    ctx.beginPath();
    ctx.arc(px, py, s.r, 0, Math.PI * 2);
    ctx.fill();
  }
  ctx.globalAlpha = 1;
  shooters = shooters.filter((s) => s.life > 0);
  for (const s of shooters) {
    const g = ctx.createLinearGradient(s.x, s.y, s.x - s.vx * 8, s.y - s.vy * 8);
    g.addColorStop(0, 'rgba(255,255,255,' + s.life + ')');
    g.addColorStop(1, 'rgba(124,92,255,0)');
    ctx.strokeStyle = g;
    ctx.lineWidth = 2;
    ctx.beginPath();
    ctx.moveTo(s.x, s.y);
    ctx.lineTo(s.x - s.vx * 8, s.y - s.vy * 8);
    ctx.stroke();
    s.x += s.vx; s.y += s.vy; s.life -= 0.018;
  }
  requestAnimationFrame(draw);
}
draw();

// ===== 2. PLANETS =====
const planets = [
  ['Mercury', '#b0a79a', 'Closest to the Sun', 'A year on Mercury lasts only 88 Earth days.'],
  ['Venus', '#f0b24a', 'The hottest planet', 'Surface is about 465 °C, hotter than Mercury, because of its thick CO₂ atmosphere.'],
  ['Earth', '#3b82f6', 'Our home', 'The only known planet with life, and about 71% of its surface is water.'],
  ['Mars', '#ef5b3b', 'The red planet', 'Home to Olympus Mons, the tallest volcano in the Solar System.'],
  ['Jupiter', '#d9a066', 'The giant', 'Its Great Red Spot is a storm that has lasted for centuries.'],
  ['Saturn', '#e8d08a', 'Lord of the rings', 'Its density is lower than water, so it would float in a big enough ocean.'],
  ['Uranus', '#67e8f9', 'The tilted one', 'It rotates on its side, tilted at about 98 degrees.'],
  ['Neptune', '#4f6bff', 'The windy world', 'Winds reach over 2,000 km/h, the fastest in the Solar System.'],
];
const grid = document.getElementById('planetGrid');
planets.forEach(([name, color, short, fact], i) => {
  const el = document.createElement('div');
  el.className = 'planet';
  el.style.setProperty('--c', color);
  el.style.transitionDelay = i * 60 + 'ms';
  el.innerHTML =
    '<div class="orb"></div><h3></h3><div class="short"></div><div class="fact"></div>';
  el.querySelector('h3').textContent = name;
  el.querySelector('.short').textContent = short;
  el.querySelector('.fact').textContent = fact;
  el.addEventListener('click', () => el.classList.toggle('open'));
  grid.appendChild(el);
});

// ===== 3. SCROLL REVEAL =====
const io = new IntersectionObserver((entries) => {
  entries.forEach((e) => { if (e.isIntersecting) { e.target.classList.add('show'); io.unobserve(e.target); } });
}, { threshold: 0.15 });
document.querySelectorAll('.reveal, .planet').forEach((el) => io.observe(el));

// ===== 4. AUTH UI =====
const tabs = document.querySelector('.tabs');
const msg = document.getElementById('msg');
const authCard = document.getElementById('authCard');
const dashCard = document.getElementById('dashCard');

function showMsg(text, ok) {
  msg.textContent = text;
  msg.className = 'msg ' + (ok ? 'ok' : 'err');
}

document.querySelectorAll('.tab').forEach((btn) => {
  btn.addEventListener('click', () => {
    document.querySelectorAll('.tab').forEach((b) => b.classList.remove('active'));
    document.querySelectorAll('.form').forEach((f) => f.classList.remove('active'));
    btn.classList.add('active');
    const isLogin = btn.dataset.tab === 'login';
    tabs.classList.toggle('reg', !isLogin);
    document.getElementById(isLogin ? 'loginForm' : 'registerForm').classList.add('active');
    msg.textContent = '';
  });
});

async function post(url, data) {
  const res = await fetch(url, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(data),
  });
  return { ok: res.ok, data: await res.json().catch(() => ({})) };
}

function showDashboard(user) {
  document.getElementById('who').textContent = user.username;
  document.getElementById('role').textContent = user.role;
  authCard.hidden = true;
  document.querySelector('.hero-text').hidden = true;
  dashCard.hidden = false;
  dashCard.style.animation = 'fadeUp .5s ease';
  if (window.loadVault) window.loadVault(user);
}

document.getElementById('loginForm').addEventListener('submit', async (e) => {
  e.preventDefault();
  const btn = e.target.querySelector('button');
  btn.disabled = true;
  const f = new FormData(e.target);
  const r = await post('/api/auth/login', { username: f.get('username'), password: f.get('password') });
  btn.disabled = false;
  if (r.ok) { showDashboard(r.data); e.target.reset(); msg.textContent = ''; }
  else showMsg(r.data.error || 'Login failed', false);
});

document.getElementById('registerForm').addEventListener('submit', async (e) => {
  e.preventDefault();
  const btn = e.target.querySelector('button');
  btn.disabled = true;
  const f = new FormData(e.target);
  const r = await post('/api/auth/register', { username: f.get('username'), password: f.get('password') });
  btn.disabled = false;
  if (r.ok) { showMsg('Account created. You can log in now.', true); e.target.reset(); document.querySelector('[data-tab=login]').click(); showMsg('Account created. You can log in now.', true); }
  else showMsg(r.data.error || 'Registration failed', false);
});

document.getElementById('logoutBtn').addEventListener('click', async () => {
  await post('/api/auth/logout', {});
  dashCard.hidden = true;
  authCard.hidden = false;
  document.querySelector('.hero-text').hidden = false;
});
// If already logged in (valid cookie), go straight to the dashboard
fetch('/api/auth/me').then((r) => (r.ok ? r.json() : null)).then((u) => { if (u) showDashboard(u); });