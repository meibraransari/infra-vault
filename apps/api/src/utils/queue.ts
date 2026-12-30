/** Lets only a few tasks run at the same time, for work that needs much memory. The others wait in line. */
export function createQueue(maxRunning: number) {
  const waiting: Array<() => void> = [];
  let running = 0;

  return async (task: () => Promise<void>): Promise<void> => {
    if (running < maxRunning) running += 1;
    else await new Promise<void>(resolve => waiting.push(resolve));
    try {
      await task();
    } finally {
      const next = waiting.shift();
      if (next) next();
      else running -= 1;
    }
  };
}
