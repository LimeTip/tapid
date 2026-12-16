'use strict';
const { createApp } = require('./app');
const port = Number(process.env.PORT || 3000);
createApp({ log: true }).listen(port, '127.0.0.1', () => console.log(`listening on ${port}`));
