'use strict';

const { parentPort, workerData } = require('node:worker_threads');
const { runBenchmarks } = require('./crypto/benchmarkRunner.js');

if (!parentPort) {
  throw new Error('benchmarkWorker.js phải được thực thi bên trong node:worker_threads.');
}

try {
  const config = workerData && typeof workerData === 'object' ? workerData : {};
  const data = runBenchmarks({
    sizesMb: config.sizesMb,
    runsPerCase: config.runsPerCase,
    runsPerCase190b: config.runsPerCase190b,
    savePath: null,
    onProgress: (payload) => {
      parentPort.postMessage({ type: 'progress', payload });
    },
  });
  parentPort.postMessage({ type: 'result', data });
} catch (err) {
  parentPort.postMessage({
    type: 'error',
    name: err && err.name ? err.name : 'Error',
    code: err && err.code ? err.code : undefined,
    message: err && err.message ? err.message : String(err),
  });
}
