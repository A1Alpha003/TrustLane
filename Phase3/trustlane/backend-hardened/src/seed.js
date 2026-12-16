const bcrypt = require('bcryptjs');
const db = require('./db');

async function waitForDb() {
  for (let i = 0; i < 30; i++) {
    try { await db.query('SELECT 1'); return; } catch (e) { await new Promise(r => setTimeout(r, 1000)); }
  }
  throw new Error('database not reachable');
}

(async () => {
  await waitForDb();
  const n = await db.query('SELECT count(*)::int AS n FROM users');
  if (n.rows[0].n > 0) { console.log('seed: already present'); process.exit(0); }

  const ag = await db.query(`INSERT INTO agencies(name) VALUES ('Pixel Forge Studio'), ('Northwind Devs') RETURNING id`);
  const [a1, a2] = ag.rows.map(r => r.id);
  const pw = await bcrypt.hash('Password123!', 12);
  const users = [
    ['admin@trustlane.test',     'Platform Admin',   'admin',          null],
    ['client1@trustlane.test',   'Ayesha Client',    'client',         null],
    ['client2@trustlane.test',   'Bilal Client',     'client',         null],
    ['free1@trustlane.test',     'Farhan Freelancer','freelancer',     null],
    ['free2@trustlane.test',     'Hira Freelancer',  'freelancer',     null],
    ['mgr1@trustlane.test',      'Sana Manager',     'agency_manager', a1],
    ['mgr2@trustlane.test',      'Omar Manager',     'agency_manager', a2],
    ['arb1@trustlane.test',      'Zara Arbitrator',  'arbitrator',     null],
    ['arb2@trustlane.test',      'Nadia Arbitrator', 'arbitrator',     null]
  ];
  const ids = {};
  for (const [email, name, role, agency] of users) {
    const r = await db.query('INSERT INTO users(email,password_hash,full_name,role,agency_id) VALUES ($1,$2,$3,$4,$5) RETURNING id', [email, pw, name, role, agency]);
    ids[email] = r.rows[0].id;
    const bal = role === 'client' ? 500000 : role === 'freelancer' ? 0 : 10000;
    await db.query('INSERT INTO wallets(user_id, balance_cents) VALUES ($1,$2)', [r.rows[0].id, bal]);
  }
  await db.query('INSERT INTO wallets(agency_id, balance_cents) VALUES ($1,250000), ($2,100000)', [a1, a2]);

  const j1 = await db.query(`INSERT INTO jobs(client_id,title,description,category,budget_cents) VALUES ($1,'Landing page redesign','Redesign marketing site in React.','web',120000) RETURNING id`, [ids['client1@trustlane.test']]);
  await db.query(`INSERT INTO jobs(client_id,title,description,category,budget_cents) VALUES ($1,'Logo and brand kit','Logo, colours and typography.','design',60000)`, [ids['client2@trustlane.test']]);
  await db.query(`INSERT INTO jobs(client_id,title,description,category,budget_cents) VALUES ($1,'REST API for inventory','Node API with PostgreSQL.','backend',200000)`, [ids['client2@trustlane.test']]);
  await db.query(`INSERT INTO proposals(job_id,freelancer_id,cover_letter,price_cents,status) VALUES ($1,$2,'I can deliver in 2 weeks.',110000,'ACCEPTED')`, [j1.rows[0].id, ids['free1@trustlane.test']]);
  const c = await db.query(`INSERT INTO contracts(job_id,client_id,freelancer_id,total_cents) VALUES ($1,$2,$3,110000) RETURNING id`, [j1.rows[0].id, ids['client1@trustlane.test'], ids['free1@trustlane.test']]);
  await db.query(`UPDATE jobs SET status='IN_PROGRESS' WHERE id=$1`, [j1.rows[0].id]);
  await db.query(`INSERT INTO milestones(contract_id,title,amount_cents,state) VALUES ($1,'Wireframes',30000,'DRAFT'), ($1,'Final build',80000,'DRAFT')`, [c.rows[0].id]);

  await db.query(`INSERT INTO promo_codes(code, amount_cents) VALUES ('WELCOME10', 1000)`);
  await db.query(`UPDATE users SET agency_id = $1 WHERE id = $2`, [a1, ids['mgr1@trustlane.test']]);
  await db.query(`UPDATE users SET agency_id = $1 WHERE id = $2`, [a2, ids['mgr2@trustlane.test']]);
  await db.query(`INSERT INTO disputes(milestone_id, opened_by, arbitrator_id, reason) SELECT id, $1, $2, 'Quality concern' FROM milestones LIMIT 1`, [ids['client1@trustlane.test'], ids['arb1@trustlane.test']]);
  await db.query(`INSERT INTO dispute_evidence(dispute_id, user_id, note) SELECT id, $1, 'Confidential note: client paid a kickback to expedite review.' FROM disputes LIMIT 1`, [ids['client1@trustlane.test']]);
  console.log('seed: done');
  process.exit(0);
})().catch(e => { console.error(e); process.exit(1); });
