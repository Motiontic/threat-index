-- 1 when the record marks the package as malicious (OpenSSF malicious-packages, MAL- ids, or CWE-506).
ALTER TABLE package_advisories ADD COLUMN malicious INTEGER NOT NULL DEFAULT 0;
