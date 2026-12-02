// pm2 start ecosystem.config.js   (jedna instancja: magazyn JSON nie jest współdzielony między procesami)
module.exports = {
  apps: [{
    name: 'l34rn3xpl0it',
    script: 'server.js',
    cwd: __dirname,
    instances: 1,
    exec_mode: 'fork',
    max_memory_restart: '200M',
    env: { NODE_ENV: 'production' }
  }]
};
