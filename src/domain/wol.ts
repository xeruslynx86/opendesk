import dgram from 'node:dgram';

/**
 * Builds an IEEE 802.3 Wake-on-LAN Magic Packet:
 * 6 bytes of 0xFF followed by 16 repetitions of the 6-byte target MAC address (102 bytes total).
 */
export function buildMagicPacket(macAddress: string): Buffer {
  const clean = macAddress.replace(/[^0-9a-fA-F]/g, '');
  if (clean.length !== 12) {
    throw new Error(`Invalid MAC address: "${macAddress}"`);
  }
  const macBytes = Buffer.from(clean, 'hex');
  const packet = Buffer.alloc(6 + 16 * 6);
  packet.fill(0xff, 0, 6);
  for (let i = 0; i < 16; i++) {
    macBytes.copy(packet, 6 + i * 6);
  }
  return packet;
}

export async function sendWakeOnLan(
  macAddress: string,
  broadcastAddress = '255.255.255.255',
  ports: number[] = [9, 7]
): Promise<void> {
  const packet = buildMagicPacket(macAddress);
  await new Promise<void>((resolve, reject) => {
    const socket = dgram.createSocket('udp4');
    socket.on('error', (err) => {
      socket.close();
      reject(err);
    });
    socket.bind(() => {
      try {
        socket.setBroadcast(true);
      } catch {
        // Ignore on interfaces that don't require explicit flag
      }
      let remaining = ports.length;
      for (const port of ports) {
        socket.send(packet, 0, packet.length, port, broadcastAddress, (err) => {
          if (err) {
            socket.close();
            reject(err);
            return;
          }
          remaining--;
          if (remaining === 0) {
            socket.close();
            resolve();
          }
        });
      }
    });
  });
}
