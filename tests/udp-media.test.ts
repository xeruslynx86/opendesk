import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import test from 'node:test';
import { DecodedFrame, encodeFrame, MessageType } from '../src/domain/protocol';
import { UdpMediaChannel } from '../src/transport/udp-media';

async function createConnectedPair(): Promise<{
  host: UdpMediaChannel;
  controller: UdpMediaChannel;
}> {
  const sessionKey = crypto.randomBytes(32);
  const punchToken = crypto.randomBytes(8).toString('hex');

  const host = new UdpMediaChannel({ role: 'host', sessionKey, punchToken });
  const controller = new UdpMediaChannel({ role: 'controller', sessionKey, punchToken });

  const [hostInfo, ctrlInfo] = await Promise.all([host.start(), controller.start()]);

  const hostReady = new Promise<void>((resolve) => host.once('connected', () => resolve()));
  const ctrlReady = new Promise<void>((resolve) => controller.once('connected', () => resolve()));

  host.addPeerCandidates([{ ip: '127.0.0.1', port: ctrlInfo.localPort }]);
  controller.addPeerCandidates([{ ip: '127.0.0.1', port: hostInfo.localPort }]);

  await Promise.all([hostReady, ctrlReady]);
  return { host, controller };
}

test('UdpMediaChannel delivers large keyframes (>140 KB) intact over UDP with micro-pacing', async () => {
  const { host, controller } = await createConnectedPair();
  try {
    const keyframeBytes = crypto.randomBytes(145_000);
    const encoded = encodeFrame(
      MessageType.ScreenFrame,
      { seq: 1, keyframe: true, width: 1920, height: 1080, format: 'hevc' },
      keyframeBytes
    );

    const received = new Promise<DecodedFrame>((resolve) => {
      controller.once('frame', (f: DecodedFrame) => resolve(f));
    });

    const sent = host.sendEncodedFrame(encoded);
    assert.equal(sent, true);

    const frame = await received;
    assert.equal(frame.type, MessageType.ScreenFrame);
    assert.equal(frame.meta.seq, 1);
    assert.equal(frame.binary.equals(keyframeBytes), true);
    assert.equal(controller.getStats().droppedFrames, 0);
  } finally {
    host.close();
    controller.close();
  }
});

test('UdpMediaChannel recovers dropped video fragments via Selective NACK and preserves strict seq order', async () => {
  const { host, controller } = await createConnectedPair();
  try {
    const receivedSeqs: number[] = [];
    const allReceived = new Promise<void>((resolve) => {
      controller.on('frame', (f: DecodedFrame) => {
        if (f.type === MessageType.ScreenFrame) {
          receivedSeqs.push(Number(f.meta.seq));
          if (receivedSeqs.length === 2) resolve();
        }
      });
    });

    // Drop 2 fragments of the first multi-fragment frame on the first transmission only
    const hostSock = (host as unknown as { socket: { send: (...args: unknown[]) => void } }).socket;
    const origSend = hostSock.send.bind(hostSock);
    let packetIndex = 0;
    hostSock.send = (...args: unknown[]) => {
      packetIndex++;
      if (packetIndex === 2 || packetIndex === 4) {
        return;
      }
      origSend(...args);
    };

    const frame1Bytes = crypto.randomBytes(8_000); // ~7 fragments
    const frame2Bytes = crypto.randomBytes(2_500); // ~3 fragments

    assert.equal(
      host.sendEncodedFrame(
        encodeFrame(MessageType.ScreenFrame, { seq: 10, keyframe: false, format: 'hevc' }, frame1Bytes)
      ),
      true
    );

    // Send frame 2 shortly after — it arrives complete BEFORE frame 1's NACK finishes
    await new Promise((r) => setTimeout(r, 8));
    assert.equal(
      host.sendEncodedFrame(
        encodeFrame(MessageType.ScreenFrame, { seq: 11, keyframe: false, format: 'hevc' }, frame2Bytes)
      ),
      true
    );

    await allReceived;

    // In-order video hold + NACK ensures seq 10 arrives BEFORE seq 11 with zero decoder freeze
    assert.deepEqual(receivedSeqs, [10, 11]);
    const ctrlStats = controller.getStats();
    const hostStats = host.getStats();
    assert.equal(ctrlStats.droppedFrames, 0);
    assert.ok(ctrlStats.recoveredFrames >= 1, `expected recoveredFrames >= 1, got ${ctrlStats.recoveredFrames}`);
    assert.ok(ctrlStats.nacksSent >= 1, `expected nacksSent >= 1, got ${ctrlStats.nacksSent}`);
    assert.ok(hostStats.nacksReceived >= 1, `expected nacksReceived >= 1, got ${hostStats.nacksReceived}`);
  } finally {
    host.close();
    controller.close();
  }
});
