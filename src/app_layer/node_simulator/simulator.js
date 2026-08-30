const { randomInt } = require('node:crypto');

const DEVICE_ID = 'node-device-01';
const temperature = (randomInt(1800, 3210) / 100).toFixed(2);
const humidity = (randomInt(3000, 8010) / 100).toFixed(2);
const timestamp = new Date().toISOString();

console.log('=== Node.js IoT Device Simulator ===');
console.log(`Device ID: ${DEVICE_ID}`);
console.log(`Temperature: ${temperature} °C`);
console.log(`Humidity: ${humidity} %`);
console.log(`Timestamp: ${timestamp}`);
console.log('Sensor data generated successfully.');
