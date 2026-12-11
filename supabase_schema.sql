-- GHEE AUTH — Supabase PostgreSQL Schema
-- Run this in Supabase SQL Editor if using Supabase persistence.

create table if not exists ghee_store (
  id text primary key,
  data jsonb not null default '{}'::jsonb,
  updated_at timestamptz not null default now()
);
