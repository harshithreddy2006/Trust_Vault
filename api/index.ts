import { createApp } from '../src/server/app.ts';
import { createDatabase } from '../src/server/db.ts';

const db = createDatabase();
const app = createApp(db);

export default app;
