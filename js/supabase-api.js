/* ==========================================================================
   SUPABASE ADAPTER FOR TMMIN ⇄ INTACS MONITORING (MULTI-PLANT: P1 & P2)
   ========================================================================== */

const CFG = window.APP_CONFIG || {};
if (!CFG.SUPABASE_URL || !CFG.SUPABASE_KEY) {
  console.error("Konfigurasi Supabase belum diisi di js/config.js");
}
const sb = window.supabase.createClient(CFG.SUPABASE_URL, CFG.SUPABASE_KEY);

const ADMIN_ONLY_FN = {
  getClosingBaseData: true, getClosingInvoiceSaved: true, saveClosingInvoice: true,
  getBalanceBaseData: true, getBalanceFileSaved: true, saveBalanceFile: true,
  updateBalanceArup: true, listUsers: true, saveUser: true, deleteUser: true
};

async function sha256(str) {
  const buf = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(str));
  return Array.from(new Uint8Array(buf)).map(b => b.toString(16).padStart(2, '0')).join('');
}

function zeros(n) { return Array(n).fill(0); }
function nonZero(o) {
  const r = {};
  Object.keys(o).forEach(k => { if (o[k]) r[k] = o[k]; });
  return r;
}

const normPlant = p => (String(p || '').toUpperCase() === 'P2' ? 'P2' : 'P1');

function assertPlantAccess(user, plant) {
  const acc = (user && user.plantAccess) || 'ALL';
  if (acc !== 'ALL' && acc !== plant) {
    throw new Error(`Akses ditolak: akun Anda hanya memiliki akses untuk ${acc === 'P1' ? 'Plant 1' : 'Plant 2'}.`);
  }
}

async function fetchAllRows(table, selectCols, filterFn) {
  const PAGE = 1000;
  let from = 0, out = [];
  while (true) {
    let q = sb.from(table).select(selectCols).range(from, from + PAGE - 1);
    if (filterFn) q = filterFn(q);
    const { data, error } = await q;
    if (error) throw new Error(error.message);
    if (!data || !data.length) break;
    out = out.concat(data);
    if (data.length < PAGE) break;
    from += PAGE;
  }
  return out;
}

function getSessionUser() {
  try {
    const raw = sessionStorage.getItem('tmmin_user');
    return raw ? JSON.parse(raw) : null;
  } catch (e) { return null; }
}
function setSessionUser(u) {
  try {
    u ? sessionStorage.setItem('tmmin_user', JSON.stringify(u)) : sessionStorage.removeItem('tmmin_user');
  } catch (e) {}
}

const BACKEND = {
  async login(username, password) {
    const u = String(username || '').trim().toLowerCase();
    const p = String(password || '');
    if (!u || !p) throw new Error('Username dan password wajib diisi.');

    const { data, error } = await sb.from('users').select('*').eq('username', u).maybeSingle();
    if (error) throw new Error(error.message);
    if (!data) throw new Error('Username atau password salah.');

    const hash = await sha256(p);
    if (hash !== data.pass_hash) throw new Error('Username atau password salah.');
    if (!data.active) throw new Error('Akun ini dinonaktifkan. Hubungi Administrator.');

    const user = {
      username: data.username,
      name: data.name || data.username,
      role: data.role,
      plantAccess: data.plant_access || 'ALL'
    };
    const token = crypto.randomUUID ? crypto.randomUUID() : String(Date.now());
    setSessionUser(user);
    return { token, defaultPw: (u === 'admin' && p === 'admin123'), user };
  },

  logout() {
    setSessionUser(null);
    return { ok: true };
  },

  async whoami(user) {
    const { data } = await sb.from('users').select('username,name,role,active,plant_access').eq('username', user.username).maybeSingle();
    if (!data || !data.active) throw new Error('SESSION_EXPIRED');
    const fresh = {
      username: data.username,
      name: data.name || data.username,
      role: data.role,
      plantAccess: data.plant_access || 'ALL'
    };
    setSessionUser(fresh);
    return fresh;
  },

  async changeMyPassword(user, oldPw, newPw) {
    if (String(newPw || '').length < 6) throw new Error('Password baru minimal 6 karakter.');
    const { data, error } = await sb.from('users').select('pass_hash').eq('username', user.username).single();
    if (error) throw new Error(error.message);
    if (await sha256(oldPw) !== data.pass_hash) throw new Error('Password lama tidak sesuai.');

    const newHash = await sha256(newPw);
    const { error: upErr } = await sb.from('users')
      .update({ pass_hash: newHash, updated_at: new Date().toISOString() })
      .eq('username', user.username);
    if (upErr) throw new Error(upErr.message);
    return { ok: true };
  },

  async listUsers() {
    const { data, error } = await sb.from('users').select('username,name,role,active,plant_access,updated_at').order('username');
    if (error) throw new Error(error.message);
    return data.map(u => ({
      username: u.username,
      name: u.name,
      role: u.role,
      active: u.active,
      plantAccess: u.plant_access || 'ALL',
      updatedAt: (u.updated_at || '').replace('T', ' ').slice(0, 19)
    }));
  },

  async saveUser(payload) {
    const uname = String(payload.username || '').trim().toLowerCase();
    if (!/^[a-z0-9._-]{3,30}$/.test(uname)) {
      throw new Error('Username 3-30 karakter (huruf kecil, angka, titik, underscore, strip).');
    }
    const name = String(payload.name || '').trim() || uname;
    const role = payload.role === 'admin' ? 'admin' : 'user';
    const active = !!payload.active;
    const plant_access = ['P1', 'P2', 'ALL'].includes(payload.plantAccess) ? payload.plantAccess : 'ALL';
    const pw = String(payload.password || '');

    if (payload.isNew) {
      if (pw.length < 6) throw new Error('Password minimal 6 karakter.');
      const { data: exist } = await sb.from('users').select('username').eq('username', uname).maybeSingle();
      if (exist) throw new Error(`Username "${uname}" sudah terdaftar.`);
      const pass_hash = await sha256(pw);
      const { error } = await sb.from('users').insert({ username: uname, name, role, active, plant_access, pass_hash });
      if (error) throw new Error(error.message);
    } else {
      const upd = { name, role, active, plant_access, updated_at: new Date().toISOString() };
      if (pw !== '') {
        if (pw.length < 6) throw new Error('Password baru minimal 6 karakter.');
        upd.pass_hash = await sha256(pw);
      }
      const { error } = await sb.from('users').update(upd).eq('username', uname);
      if (error) throw new Error(error.message);
    }
    return { ok: true };
  },

  async deleteUser(me, username) {
    const uname = String(username || '').trim().toLowerCase();
    if (me && uname === me.username) throw new Error('Tidak dapat menghapus akun Anda sendiri.');
    const { error } = await sb.from('users').delete().eq('username', uname);
    if (error) throw new Error(error.message);
    return { ok: true };
  },

  async getStatus(plant) {
    plant = normPlant(plant);
    const { data, error } = await sb.rpc('get_db_summary', { p_plant: plant });
    if (error) throw new Error(error.message);
    const projRef = (CFG.SUPABASE_URL || '').replace(/^https?:\/\//, '').split('.')[0];
    return {
      plant,
      orderRows: data.orderRows || 0,
      intacsRows: data.intacsRows || 0,
      masterRows: data.masterRows || 0,
      orderMonths: data.orderMonths || {},
      intacsMonths: data.intacsMonths || {},
      url: projRef ? `https://supabase.com/dashboard/project/${projRef}/editor` : '#'
    };
  },

  async getInit(plant) {
    plant = normPlant(plant);
    const status = await BACKEND.getStatus(plant);
    const allMonths = Object.keys(Object.assign({}, status.orderMonths, status.intacsMonths)).sort();
    const latestYm = allMonths.length ? allMonths[allMonths.length - 1] : '';
    const month = latestYm ? await BACKEND.getMonthData(plant, latestYm) : null;
    return { plant, status, ym: latestYm, month };
  },

  async getMaster(plant) {
    plant = normPlant(plant);
    const rows = await fetchAllRows('master_parts', '*', q => q.eq('plant', plant).order('dock').order('part_no'));
    return rows.map(r => ({
      plant: r.plant || plant,
      dock: r.dock || '',
      id: r.id_inv || '',
      part: r.part_no || '',
      name: r.part_name || '',
      uniq: r.uniq || ''
    }));
  },

  async saveMaster(plant, rows) {
    plant = normPlant(plant);
    const mapped = (rows || []).map(r => ({
      plant,
      dock: String(r[0] || '').trim(),
      id_inv: String(r[1] || '').trim(),
      part_no: String(r[2] || '').trim(),
      part_name: String(r[3] || '').trim(),
      uniq: String(r[4] || '').trim()
    })).filter(r => r.part_no !== '');

    const { error: delErr } = await sb.from('master_parts').delete().eq('plant', plant);
    if (delErr) throw new Error(delErr.message);
    if (mapped.length) {
      const { error } = await sb.from('master_parts').upsert(mapped, { onConflict: 'plant,part_no' });
      if (error) throw new Error(error.message);
    }
    return { ok: true };
  },

  async getOrderUniqs(plant) {
    plant = normPlant(plant);
    const rows = await fetchAllRows('orders', 'uniq_full', q => q.eq('plant', plant));
    return rows.map(r => r.uniq_full);
  },

  async getUnmappedParts(plant) {
    plant = normPlant(plant);
    const [master, orders] = await Promise.all([
      BACKEND.getMaster(plant),
      fetchAllRows('orders', 'part_no,dock,uniq_part,part_name,pcs', q => q.eq('plant', plant))
    ]);
    const known = new Set(master.map(m => m.part));
    const out = {};
    orders.forEach(o => {
      if (!o.part_no || o.pcs <= 0 || known.has(o.part_no)) return;
      if (!out[o.part_no]) {
        out[o.part_no] = { part: o.part_no, dock: o.dock || '', uniq: o.uniq_part || '', name: o.part_name || '', qty: 0 };
      }
      out[o.part_no].qty += o.pcs;
    });
    return Object.values(out);
  },

  async uploadRows(plant, key, rows) {
    plant = normPlant(plant);
    if (!rows || !rows.length) return { ok: true, written: 0, skipped: 0 };

    if (key === 'MASTER') {
      await BACKEND.saveMaster(plant, rows);
      return { ok: true, written: rows.length, skipped: 0 };
    }

    if (key === 'ORDER') {
      const map = new Map();
      let skipped = 0;
      rows.forEach(r => {
        const pcs = Number(r[6]) || 0;
        const dt = String(r[10] || '').trim();
        const u = String(r[13] || '').trim() || `${r[1]}${r[11]}${r[12]}${r[0]}${r[4]}`;
        if (pcs <= 0 || !dt || !u || map.has(u)) { skipped++; return; }
        map.set(u, {
          plant,
          uniq_full: u,
          ym: dt.slice(0, 7),
          manifest: String(r[0] || ''),
          dock: String(r[1] || ''),
          order_no: String(r[2] || ''),
          part_no: String(r[3] || ''),
          uniq_part: String(r[4] || ''),
          snp: Number(r[5]) || 0,
          pcs,
          kbn: Number(r[7]) || 0,
          supplier: String(r[8] || ''),
          part_name: String(r[9] || ''),
          departure_kbi: dt,
          p_lane: String(r[11] || ''),
          cycle: Number(r[12]) || 0
        });
      });

      const payload = [...map.values()];
      const existing = new Set((await fetchAllRows('orders', 'uniq_full', q => q.eq('plant', plant).in('uniq_full', payload.map(x => x.uniq_full)))).map(x => x.uniq_full));
      const fresh = payload.filter(x => !existing.has(x.uniq_full));
      skipped += (payload.length - fresh.length);

      for (let i = 0; i < fresh.length; i += 1000) {
        const { error } = await sb.from('orders').upsert(fresh.slice(i, i + 1000), { onConflict: 'uniq_full', ignoreDuplicates: true });
        if (error) throw new Error(error.message);
      }
      return { ok: true, written: fresh.length, skipped };
    }

    if (key === 'INTACS') {
      const map = new Map();
      let skipped = 0;
      const datesByPlant = {};

      rows.forEach(r => {
        const dt = String(r[9] || '').trim();
        const idInv = String(r[2] || '').trim();
        const rowPlant = r[12] ? normPlant(r[12]) : plant;
        if (!dt || !idInv) { skipped++; return; }
        const sig = `${rowPlant}|${r[0]}|${r[1]}|${idInv}|${r[4]}|${r[5]}|${r[6]}|${r[8]}|${dt}`;
        if (map.has(sig)) { skipped++; return; }
        map.set(sig, {
          plant: rowPlant,
          sig,
          ym: dt.slice(0, 7),
          order_no: String(r[0] || ''),
          order_date: String(r[1] || ''),
          id_inv: idInv,
          inventory_name: String(r[3] || ''),
          part_no: String(r[4] || ''),
          order_qty: Number(r[5]) || 0,
          received_qty: Number(r[6]) || 0,
          remain_qty: Number(r[7]) || 0,
          do_no: String(r[8] || ''),
          do_date: dt,
          order_ref: String(r[10] || ''),
          status_do: String(r[11] || '')
        });
        (datesByPlant[rowPlant] = datesByPlant[rowPlant] || new Set()).add(dt);
      });

      const payload = [...map.values()];
      if (!payload.length) return { ok: true, written: 0, skipped };

      // Hapus data Intacs lama pada tanggal DO yang ada di file baru agar revisi qty otomatis ter-update
      for (const pKey of Object.keys(datesByPlant)) {
        const dtList = [...datesByPlant[pKey]];
        for (let i = 0; i < dtList.length; i += 200) {
          const { error: delErr } = await sb.from('intacs')
            .delete()
            .eq('plant', pKey)
            .in('do_date', dtList.slice(i, i + 200));
          if (delErr) throw new Error(delErr.message);
        }
      }

      for (let i = 0; i < payload.length; i += 1000) {
        const { error } = await sb.from('intacs').upsert(payload.slice(i, i + 1000), { onConflict: 'sig' });
        if (error) throw new Error(error.message);
      }
      return { ok: true, written: payload.length, skipped };
    }

  async saveDo(plant, scope, dt, dock, cycle, no) {
    plant = normPlant(plant);
    dock = scope === 'DAY' ? '' : String(dock || '').trim();
    cycle = scope === 'DAY' ? '' : String(cycle || '').trim();
    no = String(no == null ? '' : no).trim();
    const id = `${plant}|${scope}|${dt}|${dock}|${cycle}`;

    if (no === '') {
      const { error } = await sb.from('do_inputs').delete().eq('id', id);
      if (error) throw new Error(error.message);
    } else {
      const { error } = await sb.from('do_inputs').upsert({
        id, plant, scope, dt, ym: dt.slice(0, 7), dock, cycle, do_no: no, updated_at: new Date().toISOString()
      }, { onConflict: 'id' });
      if (error) throw new Error(error.message);
    }
    return { ok: true };
  },

  async getMonthData(plant, ym) {
    plant = normPlant(plant);
    const [master, orders, intacs, dos] = await Promise.all([
      BACKEND.getMaster(plant),
      fetchAllRows('orders', 'part_no,pcs,departure_kbi', q => q.eq('plant', plant).eq('ym', ym)),
      fetchAllRows('intacs', 'id_inv,received_qty,do_no,do_date', q => q.eq('plant', plant).eq('ym', ym)),
      fetchAllRows('do_inputs', '*', q => q.eq('plant', plant).eq('ym', ym).eq('scope', 'DAY'))
    ]);

    const nDays = new Date(Number(ym.slice(0, 4)), Number(ym.slice(5, 7)), 0).getDate();
    const byPart = {}, byId = {};
    const rows = master.map(m => {
      const r = { dock: m.dock, id: m.id, part: m.part, name: m.name, uniq: m.uniq, order: zeros(nDays), intacs: zeros(nDays) };
      byPart[m.part] = r;
      if (m.id) byId[m.id] = r;
      return r;
    });

    const unOrder = {}, unIntacs = {}, intacsDo = {};
    orders.forEach(o => {
      const d = Number(o.departure_kbi.slice(8, 10)) - 1;
      const r = byPart[o.part_no];
      if (r && d >= 0 && d < nDays) r.order[d] += o.pcs;
      else if (!r) unOrder[o.part_no] = (unOrder[o.part_no] || 0) + o.pcs;
    });

    intacs.forEach(o => {
      const d = Number(o.do_date.slice(8, 10)) - 1;
      const r = byId[o.id_inv];
      if (r && d >= 0 && d < nDays) r.intacs[d] += o.received_qty;
      else if (!r) unIntacs[o.id_inv] = (unIntacs[o.id_inv] || 0) + o.received_qty;

      if (o.do_no) {
        const k = `${o.do_date}|${o.id_inv}`;
        (intacsDo[k] = intacsDo[k] || {})[o.do_no] = (intacsDo[k][o.do_no] || 0) + o.received_qty;
      }
    });

    return {
      plant, ym, nDays, rows,
      unmapped: { order: nonZero(unOrder), intacs: nonZero(unIntacs) },
      intacsDo,
      doDay: dos.map(e => ({ scope: e.scope, dt: e.dt, dock: e.dock, cycle: e.cycle, no: e.do_no }))
    };
  },

  async getDailyData(plant, ymd) {
    plant = normPlant(plant);
    const ym = ymd.slice(0, 7);
    const [master, orders, intacs, dos] = await Promise.all([
      BACKEND.getMaster(plant),
      fetchAllRows('orders', 'part_no,pcs,cycle,departure_kbi', q => q.eq('plant', plant).eq('ym', ym).like('departure_kbi', `${ymd}%`)),
      fetchAllRows('intacs', 'id_inv,received_qty,do_no', q => q.eq('plant', plant).eq('do_date', ymd)),
      fetchAllRows('do_inputs', '*', q => q.eq('plant', plant).eq('dt', ymd).eq('scope', 'DOCK'))
    ]);

    const groups = {}, byPart = {}, byId = {};
    master.forEach(m => {
      const k = m.dock || '-';
      const g = groups[k] || (groups[k] = { dock: k, parts: [], cycles: {}, dos: {} });
      const r = { id: m.id, part: m.part, name: m.name, uniq: m.uniq, cyc: {}, order: 0, intacs: 0, diff: 0, status: '-', dosMap: {}, _g: g };
      g.parts.push(r);
      byPart[m.part] = r;
      if (m.id) byId[m.id] = r;
    });

    const unOrder = {}, unIntacs = {};
    orders.forEach(o => {
      const r = byPart[o.part_no];
      if (!r) { unOrder[o.part_no] = (unOrder[o.part_no] || 0) + o.pcs; return; }
      r.cyc[o.cycle] = (r.cyc[o.cycle] || 0) + o.pcs;
      r.order += o.pcs;
      const t = (o.departure_kbi || '').slice(11, 16);
      const cur = r._g.cycles[o.cycle];
      if (cur === undefined || (t && t < cur)) r._g.cycles[o.cycle] = t;
    });

    intacs.forEach(o => {
      const r = byId[o.id_inv];
      if (!r) { unIntacs[o.id_inv] = (unIntacs[o.id_inv] || 0) + o.received_qty; return; }
      r.intacs += o.received_qty;
      r.dosMap[o.do_no] = (r.dosMap[o.do_no] || 0) + o.received_qty;
      r._g.dos[o.do_no] = (r._g.dos[o.do_no] || 0) + o.received_qty;
    });

    const out = Object.keys(groups).map(k => {
      const g = groups[k];
      let tOrder = 0, tIntacs = 0, anyCek = false, anyOk = false;
      g.parts.forEach(r => {
        r.diff = r.intacs - r.order;
        r.status = (r.order === 0 && r.intacs === 0) ? '-' : (r.order === r.intacs ? 'OK' : 'CEK');
        if (r.status === 'CEK') anyCek = true;
        if (r.status === 'OK') anyOk = true;
        tOrder += r.order; tIntacs += r.intacs;
        r.dos = Object.keys(r.dosMap).sort().map(n => ({ no: n, qty: r.dosMap[n] }));
        delete r.dosMap; delete r._g;
      });
      const cycles = Object.keys(g.cycles).map(Number).sort((a, b) => a - b).map(c => ({ c, time: g.cycles[c] }));
      const dosList = Object.keys(g.dos).sort().map(n => ({ no: n, qty: g.dos[n] }));
      return {
        dock: g.dock, parts: g.parts, cycles, dos: dosList,
        order: tOrder, intacs: tIntacs, diff: tIntacs - tOrder,
        status: anyCek ? 'CEK' : (anyOk ? 'OK' : '-')
      };
    });

    out.sort((a, b) => {
      const na = Number(a.dock), nb = Number(b.dock);
      if (isNaN(na) && isNaN(nb)) return a.dock.localeCompare(b.dock);
      if (isNaN(na)) return 1;
      if (isNaN(nb)) return -1;
      return na - nb;
    });

    return {
      plant, date: ymd,
      groups: out,
      unmapped: { order: nonZero(unOrder), intacs: nonZero(unIntacs) },
      doInput: dos.map(e => ({ scope: e.scope, dt: e.dt, dock: e.dock, cycle: e.cycle, no: e.do_no }))
    };
  },

  async getRekapDetail(plant, ym) {
    plant = normPlant(plant);
    const [master, rawOrders, intacs, dos] = await Promise.all([
      BACKEND.getMaster(plant),
      fetchAllRows('orders', '*', q => q.eq('plant', plant).eq('ym', ym)),
      fetchAllRows('intacs', 'id_inv,do_no,do_date', q => q.eq('plant', plant).eq('ym', ym)),
      fetchAllRows('do_inputs', '*', q => q.eq('plant', plant).eq('ym', ym))
    ]);

    const masterByPart = {};
    master.forEach(m => { masterByPart[m.part] = m; });

    const doDockMap = {}, doDayMap = {};
    dos.forEach(e => {
      if (e.scope === 'DOCK') doDockMap[`${e.dt}|${e.dock}|${e.cycle}`] = e.do_no;
      else if (e.scope === 'DAY') doDayMap[e.dt] = e.do_no;
    });

    const intacsDoByDateId = {}, intacsDoByDate = {};
    intacs.forEach(o => {
      if (!o.do_no) return;
      const k1 = `${o.do_date}|${o.id_inv}`;
      (intacsDoByDateId[k1] = intacsDoByDateId[k1] || {})[o.do_no] = true;
      (intacsDoByDate[o.do_date] = intacsDoByDate[o.do_date] || {})[o.do_no] = true;
    });

    const rows = rawOrders.map(r => {
      const ymd = r.departure_kbi.slice(0, 10);
      const timeStr = r.departure_kbi.slice(11, 19) || '00:00:00';
      const mInfo = masterByPart[r.part_no] || {};
      const dock = r.dock || mInfo.dock || '';
      const uniqPart = mInfo.uniq || r.uniq_part || '';
      const idInv = mInfo.id || '';
      const cycle = String(r.cycle || '');
      const pYmd = ymd.split('-');

      let doIntacs = doDockMap[`${ymd}|${dock}|${cycle}`] || doDayMap[ymd] || '';
      if (!doIntacs) {
        const doObj = (idInv && intacsDoByDateId[`${ymd}|${idInv}`]) || intacsDoByDate[ymd];
        if (doObj) doIntacs = Object.keys(doObj).sort().join(', ');
      }

      return {
        dd: `${pYmd[2]}/${pYmd[1]}/${pYmd[0]}`,
        ymd,
        uniqDate: `${pYmd[2]}${pYmd[1]}${pYmd[0]}${dock}${cycle}`,
        time: timeStr,
        dlvDate: ymd,
        partNo: r.part_no,
        partName: r.part_name,
        manifest: r.manifest,
        orderNo: r.order_no,
        dock,
        plane: r.p_lane,
        cycle,
        snp: r.snp,
        order: r.pcs,
        kbn: r.kbn,
        doIntacs,
        uniq: uniqPart,
        uniqFull: r.uniq_full
      };
    });

    rows.sort((a, b) => {
      if (a.ymd !== b.ymd) return a.ymd.localeCompare(b.ymd);
      const da = Number(a.dock), db = Number(b.dock);
      if (a.dock !== b.dock) {
        if (isNaN(da) || isNaN(db)) return a.dock.localeCompare(b.dock);
        return da - db;
      }
      if (a.cycle !== b.cycle) return Number(a.cycle) - Number(b.cycle);
      if (a.time !== b.time) return a.time.localeCompare(b.time);
      return a.manifest.localeCompare(b.manifest);
    });

    return rows;
  },

  async getClosingBaseData(plant, ym) {
    plant = normPlant(plant);
    const [master, intacs, rekap] = await Promise.all([
      BACKEND.getMaster(plant),
      fetchAllRows('intacs', 'id_inv,received_qty,do_no,do_date', q => q.eq('plant', plant).eq('ym', ym)),
      BACKEND.getRekapDetail(plant, ym)
    ]);
    const idByPart = {}, dockByPart = {};
    master.forEach(m => { idByPart[m.part] = m.id; dockByPart[m.part] = m.dock; });

    const intacsQtyMap = {}, intacsDoMap = {};
    intacs.forEach(o => {
      const k = `${o.do_date}|${o.id_inv}`;
      intacsQtyMap[k] = (intacsQtyMap[k] || 0) + o.received_qty;
      if (o.do_no) {
        const dm = intacsDoMap[k] || (intacsDoMap[k] = {});
        dm[o.do_no] = (dm[o.do_no] || 0) + o.received_qty;
      }
    });
    return { plant, ym, rekap, idByPart, dockByPart, intacsQtyMap, intacsDoMap };
  },

  async getClosingInvoiceSaved(plant, ym) {
    plant = normPlant(plant);
    const rows = await fetchAllRows('closing_invoices', '*', q => q.eq('plant', plant).eq('ym', ym));
    return {
      plant, ym,
      fileName: rows.length ? rows[0].file_name : '',
      rows: rows.map(r => ({
        invoiceNo: r.invoice_no, manifest: r.manifest, grDate: r.gr_date, poNumber: r.po_number,
        partNo: r.part_no, partName: r.part_name, dock: r.dock,
        qty: Number(r.qty) || 0, price: Number(r.price) || 0, amount: Number(r.amount) || 0
      }))
    };
  },

  async saveClosingInvoice(plant, ym, fileName, rows) {
    plant = normPlant(plant);
    await sb.from('closing_invoices').delete().eq('plant', plant).eq('ym', ym);
    const payload = (rows || []).map(r => ({
      plant, ym, file_name: fileName || '', invoice_no: r.invoiceNo || '', manifest: r.manifest || '',
      gr_date: r.grDate || '', po_number: r.poNumber || '', part_no: r.partNo || '',
      part_name: r.partName || '', dock: r.dock || '',
      qty: Number(r.qty) || 0, price: Number(r.price) || 0, amount: Number(r.amount) || 0
    }));
    for (let i = 0; i < payload.length; i += 1000) {
      const { error } = await sb.from('closing_invoices').insert(payload.slice(i, i + 1000));
      if (error) throw new Error(error.message);
    }
    return { ok: true, count: payload.length };
  },

  async getBalanceBaseData(plant, ym) {
    plant = normPlant(plant);
    const [master, intacs, rekap] = await Promise.all([
      BACKEND.getMaster(plant),
      fetchAllRows('intacs', 'id_inv,received_qty,do_no,do_date', q => q.eq('plant', plant).eq('ym', ym)),
      BACKEND.getRekapDetail(plant, ym)
    ]);
    const idByPart = {}, nameById = {};
    master.forEach(m => {
      idByPart[m.part] = m.id;
      if (m.id && !nameById[m.id]) nameById[m.id] = m.name;
    });

    const doMap = {};
    intacs.forEach(o => {
      if (!o.do_no) return;
      const d = doMap[o.do_no] || (doMap[o.do_no] = { dono: o.do_no, date: o.do_date, items: {} });
      if (o.do_date < d.date) d.date = o.do_date;
      d.items[o.id_inv] = (d.items[o.id_inv] || 0) + o.received_qty;
    });

    const mf = {};
    rekap.forEach(r => {
      if (!r.doIntacs) return;
      r.doIntacs.split(',').map(s => s.trim()).filter(Boolean).forEach(dn => {
        (mf[dn] = mf[dn] || []).push({
          manifest: r.manifest, orderNo: r.orderNo, ymd: r.ymd, dock: r.dock,
          cycle: r.cycle, partNo: r.partNo, partName: r.partName,
          idInv: idByPart[r.partNo] || '', qty: r.order
        });
      });
    });

    return { plant, ym, dos: Object.values(doMap).sort((a, b) => a.dono.localeCompare(b.dono)), mf, nameById };
  },

  async getBalanceFileSaved(plant, ym) {
    plant = normPlant(plant);
    const rows = await fetchAllRows('balance_files', '*', q => q.eq('plant', plant).eq('ym', ym));
    return {
      plant, ym,
      fileName: rows.length ? rows[0].file_name : '',
      rows: rows.map(r => ({
        dono: r.do_no, date: r.del_date, ref: r.order_ref, id: r.id_inv, name: r.part_name,
        qty: Number(r.qty) || 0, price: Number(r.price) || 0, arup: Number(r.arup) || 0,
        varup: Number(r.varup) || 0, amount: Number(r.amount) || 0, arAmount: Number(r.ar_amount) || 0,
        arTotal: Number(r.ar_total) || 0, total: Number(r.total) || 0
      }))
    };
  },

  async saveBalanceFile(plant, ym, fileName, rows) {
    plant = normPlant(plant);
    await sb.from('balance_files').delete().eq('plant', plant).eq('ym', ym);
    const payload = (rows || []).map(r => ({
      plant, ym, file_name: fileName || '', do_no: r.dono || '', del_date: r.date || '',
      order_ref: r.ref || '', id_inv: r.id || '', part_name: r.name || '',
      qty: Number(r.qty) || 0, price: Number(r.price) || 0, arup: Number(r.arup) || 0,
      varup: Number(r.varup) || 0, amount: Number(r.amount) || 0, ar_amount: Number(r.arAmount) || 0,
      ar_total: Number(r.arTotal) || 0, total: Number(r.total) || 0
    }));
    for (let i = 0; i < payload.length; i += 1000) {
      const { error } = await sb.from('balance_files').insert(payload.slice(i, i + 1000));
      if (error) throw new Error(error.message);
    }
    return { ok: true, count: payload.length };
  },

  async updateBalanceArup(plant, ym, dono, idInv, newArup) {
    plant = normPlant(plant);
    newArup = Math.max(0, Number(newArup) || 0);
    const { data, error } = await sb.from('balance_files')
      .select('*').eq('plant', plant).eq('ym', ym).eq('do_no', String(dono).trim()).eq('id_inv', String(idInv).trim());
    if (error) throw new Error(error.message);
    if (!data || !data.length) throw new Error('Baris DO & Item tidak ditemukan di database.');

    for (const r of data) {
      const qty = Number(r.qty) || 0;
      const price = Number(r.price) || 0;
      const amount = Number(r.amount) || (qty * price);
      const oldArAmt = Number(r.ar_amount) || amount;
      const oldArTot = Number(r.ar_total) || 0;
      const vatMult = (oldArAmt > 0 && oldArTot > 0) ? (oldArTot / oldArAmt) : 1.11;
      const arAmount = newArup > 0 ? (qty * newArup) : (qty * price || amount);
      const arTotal = Math.round(arAmount * vatMult);

      const { error: uErr } = await sb.from('balance_files')
        .update({ arup: newArup, ar_amount: arAmount, ar_total: arTotal })
        .eq('id', r.id);
      if (uErr) throw new Error(uErr.message);
    }
    return { ok: true };
  }
};

const PLANT_SCOPED_FN = {
  getStatus: true, getInit: true, getMaster: true, saveMaster: true,
  getOrderUniqs: true, getUnmappedParts: true, uploadRows: true, saveDo: true,
  getMonthData: true, getDailyData: true, getRekapDetail: true,
  getClosingBaseData: true, getClosingInvoiceSaved: true, saveClosingInvoice: true,
  getBalanceBaseData: true, getBalanceFileSaved: true, saveBalanceFile: true,
  updateBalanceArup: true
};

window.google = {
  script: {
    run: (() => {
      const makeRunner = (onOk, onErr) => ({
        withSuccessHandler: fn => makeRunner(fn, onErr),
        withFailureHandler: fn => makeRunner(onOk, fn),
        login: (u, p) => BACKEND.login(u, p).then(onOk).catch(onErr),
        logout: () => Promise.resolve(BACKEND.logout()).then(onOk).catch(onErr),
        rpc: async (token, fnName, args) => {
          try {
            const user = getSessionUser();
            if (!token || !user) throw new Error('SESSION_EXPIRED');
            if (ADMIN_ONLY_FN[fnName] && String(user.role || '').trim().toLowerCase() !== 'admin') {
              throw new Error('Akses ditolak: menu ini khusus Administrator.');
            }
            const fn = BACKEND[fnName];
            if (!fn) throw new Error('Fungsi belum tersedia: ' + fnName);
            const callArgs = Array.isArray(args) ? args.slice() : [];
            if (PLANT_SCOPED_FN[fnName]) {
              const p = normPlant(window.ACTIVE_PLANT || 'P1');
              assertPlantAccess(user, p);
              callArgs.unshift(p);
            }
            if (['whoami', 'changeMyPassword', 'deleteUser'].includes(fnName)) {
              callArgs.unshift(user);
            }
            const res = await fn(...callArgs);
            if (onOk) onOk(res);
          } catch (e) {
            if (onErr) onErr(e);
          }
        }
      });
      return makeRunner(null, null);
    })()
  }
};
