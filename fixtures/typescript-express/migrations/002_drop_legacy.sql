ALTER TABLE users DROP COLUMN legacy_email;
ALTER TABLE users ADD COLUMN plan text NOT NULL;
