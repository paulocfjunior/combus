// Worker entry point. Only the default export may live here: the Workers runtime
// treats named exports of the main module as entrypoints. See src/front.ts.
import { createWorker } from "./front.ts";

const worker = createWorker();
export default { fetch: worker.fetch, scheduled: worker.scheduled };
