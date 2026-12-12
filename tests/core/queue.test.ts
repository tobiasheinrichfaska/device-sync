import { describe, expect, it } from 'vitest';
import { createWriteQueue } from '../../src/core/queue.ts';

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

describe('createWriteQueue', () => {
  it('runs jobs in queue order even when an earlier one is slower', async () => {
    const q = createWriteQueue();
    const log: string[] = [];
    await Promise.all([
      q.enqueue(async () => {
        await sleep(20);
        log.push('a');
      }),
      q.enqueue(async () => {
        await sleep(1);
        log.push('b');
      }),
      q.enqueue(() => {
        log.push('c');
      }),
    ]);
    expect(log).toEqual(['a', 'b', 'c']);
  });

  it('without it the slow older write lands last (the problem it solves)', async () => {
    let stored = 0;
    const write = async (v: number, ms: number) => {
      await sleep(ms);
      stored = v;
    };
    await Promise.all([write(1, 20), write(2, 1)]);
    expect(stored).toBe(1);
    const q = createWriteQueue();
    await Promise.all([q.enqueue(() => write(1, 20)), q.enqueue(() => write(2, 1))]);
    expect(stored).toBe(2);
  });

  it('a rejected job rejects its own promise only and does not block the queue', async () => {
    const q = createWriteQueue();
    const bad = q.enqueue(async () => {
      throw new Error('x');
    });
    const good = q.enqueue(() => 7);
    await expect(bad).rejects.toThrow('x');
    await expect(good).resolves.toBe(7);
  });

  it('a throwing synchronous job is a rejection, and queues are independent', async () => {
    const a = createWriteQueue();
    const b = createWriteQueue();
    const slow = a.enqueue(() => sleep(30));
    let ran = false;
    await b.enqueue(() => {
      ran = true;
    });
    expect(ran).toBe(true);
    await expect(
      a.enqueue(() => {
        throw new Error('sync');
      }),
    ).rejects.toThrow('sync');
    await slow;
  });
});
