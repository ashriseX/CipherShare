// Starts a long-running analysis and follows it until it finishes.
export class JobWatcher {
  constructor(api) {
    this.api = api;
    this.job = null;
    this.stopped = false;
  }

  async run(route, payload, onProgress = null) {
    let status = await this.api.call(route, payload);
    this.job = status.job;
    while (status.state === 'running') {
      if (onProgress) onProgress(status);
      await new Promise((resolve) => window.setTimeout(resolve, 250));
      if (this.stopped) return null;
      status = await this.api.call('jobs/status', { job: this.job });
    }
    this.job = null;
    if (status.state === 'done') return status.result;
    throw new Error(status.state === 'cancelled' ? 'Cancelled.' : status.error);
  }

  async cancel() {
    if (this.job) await this.api.call('jobs/cancel', { job: this.job });
  }

  // The page was left: stop following (the analysis is cancelled too).
  abandon() {
    this.stopped = true;
    this.cancel().catch(() => {});
  }
}
