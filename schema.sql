-- 1. Tabel Users
CREATE TABLE IF NOT EXISTS users (
  username TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  role TEXT NOT NULL DEFAULT 'user',
  active BOOLEAN NOT NULL DEFAULT true,
  pass_hash TEXT NOT NULL,
  updated_at TIMESTAMPTZ DEFAULT now()
);

INSERT INTO users (username, name, role, active, pass_hash)
VALUES ('admin', 'Administrator', 'admin', true, '240be518fabd2724ddb6f04eeb1da5967448d7e831c08c8fa822809f74c720a9')
ON CONFLICT (username) DO NOTHING;

-- 2. Tabel Master Part
CREATE TABLE IF NOT EXISTS master_parts (
  part_no TEXT PRIMARY KEY,
  dock TEXT DEFAULT '',
  id_inv TEXT DEFAULT '',
  part_name TEXT DEFAULT '',
  uniq TEXT DEFAULT ''
);

-- 3. Tabel Data Order
CREATE TABLE IF NOT EXISTS orders (
  uniq_full TEXT PRIMARY KEY,
  ym TEXT NOT NULL,
  manifest TEXT NOT NULL,
  dock TEXT DEFAULT '',
  order_no TEXT DEFAULT '',
  part_no TEXT NOT NULL,
  uniq_part TEXT DEFAULT '',
  snp INT DEFAULT 0,
  pcs INT DEFAULT 0,
  kbn INT DEFAULT 0,
  supplier TEXT DEFAULT '',
  part_name TEXT DEFAULT '',
  departure_kbi TEXT NOT NULL,
  p_lane TEXT DEFAULT '',
  cycle INT DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_orders_ym ON orders(ym);

-- 4. Tabel Intacs
CREATE TABLE IF NOT EXISTS intacs (
  sig TEXT PRIMARY KEY,
  ym TEXT NOT NULL,
  order_no TEXT DEFAULT '',
  order_date TEXT DEFAULT '',
  id_inv TEXT NOT NULL,
  inventory_name TEXT DEFAULT '',
  part_no TEXT DEFAULT '',
  order_qty INT DEFAULT 0,
  received_qty INT DEFAULT 0,
  remain_qty INT DEFAULT 0,
  do_no TEXT DEFAULT '',
  do_date TEXT NOT NULL,
  order_ref TEXT DEFAULT '',
  status_do TEXT DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_intacs_ym ON intacs(ym);

-- 5. Tabel No DO (Input Manual)
CREATE TABLE IF NOT EXISTS do_inputs (
  id TEXT PRIMARY KEY,
  scope TEXT NOT NULL,
  dt TEXT NOT NULL,
  ym TEXT NOT NULL,
  dock TEXT DEFAULT '',
  cycle TEXT DEFAULT '',
  do_no TEXT NOT NULL,
  updated_at TIMESTAMPTZ DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_do_ym ON do_inputs(ym);

-- 6. Tabel Closing Invoice
CREATE TABLE IF NOT EXISTS closing_invoices (
  id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  ym TEXT NOT NULL,
  file_name TEXT DEFAULT '',
  invoice_no TEXT DEFAULT '',
  manifest TEXT NOT NULL,
  gr_date TEXT DEFAULT '',
  po_number TEXT DEFAULT '',
  part_no TEXT NOT NULL,
  part_name TEXT DEFAULT '',
  dock TEXT DEFAULT '',
  qty INT DEFAULT 0,
  price NUMERIC DEFAULT 0,
  amount NUMERIC DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_closing_ym ON closing_invoices(ym);

-- 7. Tabel Balance File
CREATE TABLE IF NOT EXISTS balance_files (
  id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  ym TEXT NOT NULL,
  file_name TEXT DEFAULT '',
  do_no TEXT NOT NULL,
  del_date TEXT DEFAULT '',
  order_ref TEXT DEFAULT '',
  id_inv TEXT NOT NULL,
  part_name TEXT DEFAULT '',
  qty INT DEFAULT 0,
  price NUMERIC DEFAULT 0,
  arup NUMERIC DEFAULT 0,
  varup NUMERIC DEFAULT 0,
  amount NUMERIC DEFAULT 0,
  ar_amount NUMERIC DEFAULT 0,
  ar_total NUMERIC DEFAULT 0,
  total NUMERIC DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_balance_ym ON balance_files(ym);

-- 8. Fungsi RPC Statistik Cepat
CREATE OR REPLACE FUNCTION get_db_summary()
RETURNS JSON
LANGUAGE plpgsql
SECURITY DEFINER
AS $$
DECLARE
  order_months JSON;
  intacs_months JSON;
  order_cnt BIGINT;
  intacs_cnt BIGINT;
  master_cnt BIGINT;
BEGIN
  SELECT COUNT(*) INTO order_cnt FROM orders;
  SELECT COUNT(*) INTO intacs_cnt FROM intacs;
  SELECT COUNT(*) INTO master_cnt FROM master_parts;

  SELECT COALESCE(json_object_agg(ym, cnt), '{}'::json) INTO order_months
  FROM (SELECT ym, COUNT(*) AS cnt FROM orders GROUP BY ym) t;

  SELECT COALESCE(json_object_agg(ym, cnt), '{}'::json) INTO intacs_months
  FROM (SELECT ym, COUNT(*) AS cnt FROM intacs GROUP BY ym) t;

  RETURN json_build_object(
    'orderRows', order_cnt,
    'intacsRows', intacs_cnt,
    'masterRows', master_cnt,
    'orderMonths', order_months,
    'intacsMonths', intacs_months
  );
END;
$$;

-- 9. Izin Akses API untuk Role anon
GRANT USAGE ON SCHEMA public TO anon, authenticated;
GRANT ALL ON ALL TABLES IN SCHEMA public TO anon, authenticated;
GRANT ALL ON ALL SEQUENCES IN SCHEMA public TO anon, authenticated;
GRANT EXECUTE ON FUNCTION get_db_summary() TO anon, authenticated;
