'use strict';

const ProxyManager = require('../modules/proxy');
const BurpIntegration = require('../modules/burp-integration');

const proxy = new ProxyManager();
const burp = new BurpIntegration();

const router = require('express').Router();

// Mount proxy routes
router.use('/proxy', proxy.getRouter());

// Mount burp routes
router.use('/burp', burp.getRouter());

module.exports = router;
