import { open } from 'node:fs/promises';

const [imagePath, expectedSizeText, epochText] = process.argv.slice(2);
if (!imagePath || !expectedSizeText || !epochText) {
  throw new Error('Usage: node scripts/normalize-ext2-times.mjs IMAGE EXPECTED_SIZE EPOCH_SECONDS');
}

const expectedSize = Number(expectedSizeText);
const epoch = Number(epochText);
if (!Number.isSafeInteger(expectedSize) || expectedSize <= 0
  || !Number.isSafeInteger(epoch) || epoch < 0 || epoch > 0xffffffff) {
  throw new Error('Expected size and epoch must be unsigned integers');
}

const superblockOffset = 1024;
const writeTimeOffset = superblockOffset + 48;
const lastCheckOffset = superblockOffset + 64;
const magicOffset = superblockOffset + 56;
const readOnlyFeaturesOffset = superblockOffset + 100;
const extMagic = 0xef53;
const metadataChecksumFeature = 0x0400;

const image = await open(imagePath, 'r+');
try {
  const stat = await image.stat();
  if (!stat.isFile() || stat.size !== expectedSize) {
    throw new Error(`Refusing image size ${stat.size}; expected ${expectedSize}`);
  }
  const header = Buffer.alloc(4);
  await image.read(header, 0, 2, magicOffset);
  if (header.readUInt16LE(0) !== extMagic) throw new Error('Not an ext2/3/4 filesystem');
  await image.read(header, 0, 4, readOnlyFeaturesOffset);
  if ((header.readUInt32LE(0) & metadataChecksumFeature) !== 0) {
    throw new Error('Refusing raw normalization on a metadata-checksummed filesystem');
  }
  const timestamp = Buffer.alloc(4);
  timestamp.writeUInt32LE(epoch);
  await image.write(timestamp, 0, 4, writeTimeOffset);
  await image.write(timestamp, 0, 4, lastCheckOffset);
  await image.sync();
} finally {
  await image.close();
}
