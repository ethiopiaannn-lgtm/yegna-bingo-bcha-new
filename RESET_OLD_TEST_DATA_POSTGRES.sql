-- YEGNA BINGO: one-time cleanup of old TEST PLAYER data.
-- Run this manually in the Neon PostgreSQL SQL Editor only when ready.
-- Preserves admin_accounts and bingo_rooms (the configured stake rooms).
-- Deletes player accounts, balances, transaction history, game cards/commissions,
-- deposit/withdrawal requests, password-reset requests, and OTP challenges.
-- This SQL is NOT run automatically by the application.

BEGIN;

TRUNCATE TABLE
    money_requests,
    password_reset_requests,
    phone_otp_challenges,
    bingo_commissions,
    bingo_cards,
    transactions,
    users
RESTART IDENTITY;

UPDATE bingo_rooms
SET round_no = 1,
    phase = 'selecting',
    phase_started = 0,
    called = '',
    winner_user = NULL,
    winner_card = NULL;

COMMIT;
