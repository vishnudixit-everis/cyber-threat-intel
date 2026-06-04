-- Initialize database with extensions
CREATE EXTENSION IF NOT EXISTS "uuid-ossp";
CREATE EXTENSION IF NOT EXISTS "pgcrypto";

-- Create enum types
DO $$ BEGIN
    CREATE TYPE user_role AS ENUM ('admin', 'soc_analyst', 'security_engineer', 'viewer', 'api_user');
EXCEPTION
    WHEN duplicate_object THEN null;
END $$;

DO $$ BEGIN
    CREATE TYPE threat_severity AS ENUM ('critical', 'high', 'medium', 'low', 'info');
EXCEPTION
    WHEN duplicate_object THEN null;
END $$;

DO $$ BEGIN
    CREATE TYPE threat_category AS ENUM ('malware', 'apt', 'phishing', 'ransomware', 'vulnerability', 'threat_actor', 'campaign', 'other');
EXCEPTION
    WHEN duplicate_object THEN null;
END $$;

DO $$ BEGIN
    CREATE TYPE ioc_type AS ENUM ('ip', 'domain', 'url', 'hash_md5', 'hash_sha1', 'hash_sha256', 'email', 'file_name', 'registry', 'other');
EXCEPTION
    WHEN duplicate_object THEN null;
END $$;

DO $$ BEGIN
    CREATE TYPE incident_status AS ENUM ('new', 'investigating', 'containment', 'eradication', 'recovery', 'closed');
EXCEPTION
    WHEN duplicate_object THEN null;
END $$;

-- Create indexes for performance (will be created by Alembic migrations)
-- This is just for reference

-- Grant permissions
GRANT ALL PRIVILEGES ON DATABASE cyber_threat_intel TO cti_user;
