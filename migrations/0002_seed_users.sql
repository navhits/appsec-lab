-- Seed data (training credentials only; plaintext passwords are intentional)
INSERT OR IGNORE INTO users (name, email, phone, role, password) VALUES
  ('Alice Admin',  'alice@vulnlab.test', '+1-555-0101', 'admin',  'AdminPass!1'),
  ('Bob Member',   'bob@vulnlab.test',   '+1-555-0102', 'member', 'bobpass'),
  ('Carol Member', 'carol@vulnlab.test', '+1-555-0103', 'member', 'carolpass'),
  ('Dave Member',  'dave@vulnlab.test',  '+1-555-0104', 'member', 'davepass');
