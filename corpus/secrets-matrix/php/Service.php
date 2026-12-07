<?php
// Secret-binding matrix, PHP.

class Service
{
    private const LEGACY_SECRET = 'legacy-auth-secret-2016';
    private const API_KEY = 'acme_pay_live_9e31c2f8';

    private const KEY_NAME = 'session cookie slot';
    private const TOKEN_URL = 'https://api.internal.example/v1';
    private const SAMPLE_SECRET = 'changeme';
}
