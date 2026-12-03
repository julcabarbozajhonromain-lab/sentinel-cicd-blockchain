'use strict';
require('./env').loadEnv();
const { createContext } = require('./context');
const { createApp } = require('./app');

const ctx = createContext();
createApp(ctx).listen(ctx.config.port, ctx.config.host, () => {
  console.log(`Panel y API de QA en http://localhost:${ctx.config.port}`);
  console.log(`Exposición de métricas Prometheus: http://localhost:${ctx.config.port}/metrics`);
  const placeholder = /^(dev-|cambia-|reemplazar|change-me)/i;
  if ([ctx.config.masterKey, ctx.config.webhookSecret, ctx.config.authTokenSecret].some((s) => s.length < 32 || placeholder.test(s)) || new Set([ctx.config.masterKey, ctx.config.webhookSecret, ctx.config.authTokenSecret]).size !== 3) console.warn('AVISO: configura tres secretos aleatorios distintos de al menos 32 caracteres.');
  if (!ctx.users.list().length) console.warn('AVISO: configura ADMIN_USERNAME y ADMIN_PASSWORD para crear el primer administrador.');
});
