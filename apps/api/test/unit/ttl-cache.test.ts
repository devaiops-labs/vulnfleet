import { describe, expect, it } from 'vitest';
import { TtlCache } from '../../src/common/ttl-cache.js';

describe('TtlCache', () => {
  it('computes once per key until the entry expires', async () => {
    let time = 0;
    let calls = 0;
    const cache = new TtlCache<number>(1_000, 10, () => time);
    const compute = () => Promise.resolve(++calls);
    expect(await cache.get('a', compute)).toBe(1);
    expect(await cache.get('a', compute)).toBe(1);
    time = 999;
    expect(await cache.get('a', compute)).toBe(1);
    time = 1_000;
    expect(await cache.get('a', compute)).toBe(2);
    expect(await cache.get('b', compute)).toBe(3);
  });

  it('shares one computation between concurrent callers', async () => {
    let calls = 0;
    const cache = new TtlCache<number>(1_000, 10);
    const compute = async () => {
      calls += 1;
      await new Promise((resolve) => setTimeout(resolve, 10));
      return calls;
    };
    const results = await Promise.all([cache.get('a', compute), cache.get('a', compute)]);
    expect(results).toEqual([1, 1]);
    expect(calls).toBe(1);
  });

  it('does not keep failures', async () => {
    const cache = new TtlCache<number>(1_000, 10);
    await expect(cache.get('a', () => Promise.reject(new Error('boom')))).rejects.toThrow('boom');
    expect(await cache.get('a', () => Promise.resolve(7))).toBe(7);
  });

  it('drops the oldest entries beyond the size bound', async () => {
    const cache = new TtlCache<string>(60_000, 2);
    for (const key of ['a', 'b', 'c']) await cache.get(key, () => Promise.resolve(key));
    expect(cache.size).toBe(2);
    let recomputed = false;
    await cache.get('a', () => {
      recomputed = true;
      return Promise.resolve('a');
    });
    expect(recomputed).toBe(true);
  });
});
