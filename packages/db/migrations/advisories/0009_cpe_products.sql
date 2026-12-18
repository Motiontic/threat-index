-- One row per vendor product in NVD's CPE dictionary (source cpe-dictionary), folded from its CPE names.
-- `key` is the tool_names name-key spelling of a CPE product, so the product-data change can join on it.
CREATE TABLE cpe_products (
  key TEXT PRIMARY KEY,                 -- 'cpe:<part>:<vendor>:<product>' (cpeNameKey)
  name TEXT NOT NULL,                   -- English title with the version removed, at most 120 characters
  vendor TEXT NOT NULL,                 -- CPE vendor field, unescaped, at most 120 characters
  product TEXT NOT NULL,                -- CPE product field, unescaped, at most 120 characters
  renamed_to TEXT,                      -- name key NIST deprecated this product for, when it is another product
  modified TEXT NOT NULL,               -- the CPE name's lastModified; the newest name of a product wins
  fetched_at TEXT NOT NULL              -- time of writing
) WITHOUT ROWID;
