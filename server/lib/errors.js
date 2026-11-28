import { z } from 'zod';

export class HttpError extends Error {
  constructor(status, code, message, extra) {
    super(message);
    this.status = status;
    this.code = code;
    this.extra = extra;
  }
}
export const badRequest = (msg = 'Invalid request', code = 'BAD_REQUEST') => new HttpError(400, code, msg);
export const unauthorized = (msg = 'Sign in required') => new HttpError(401, 'UNAUTHENTICATED', msg);
export const forbidden = (msg = 'You do not have permission to do that') => new HttpError(403, 'FORBIDDEN', msg);
export const notFound = (msg = 'Not found') => new HttpError(404, 'NOT_FOUND', msg);
export const conflict = (msg) => new HttpError(409, 'CONFLICT', msg);
export const tooMany = (retryAfter) =>
  new HttpError(429, 'RATE_LIMITED', 'Too many requests. Please slow down.', { retryAfter });

/** Validate input with a zod schema; throws a 400 with field details. */
export function check(schema, data) {
  const r = schema.safeParse(data ?? {});
  if (!r.success) {
    const fields = {};
    for (const i of r.error.issues) fields[i.path.join('.') || '_'] = i.message;
    const first = r.error.issues[0];
    const where = first.path.length ? `${first.path.join('.')}: ` : '';
    throw new HttpError(400, 'VALIDATION_ERROR', `${where}${first.message}`, { fields });
  }
  return r.data;
}

// Shared field validators
export const zId = z.coerce.number().int().positive();
export const zEmail = z.string().trim().toLowerCase().email().max(254);
export const zUsername = z
  .string()
  .trim()
  .min(3)
  .max(32)
  .regex(/^[a-zA-Z0-9_.-]+$/, 'Only letters, numbers, dot, dash and underscore');
export const zPassword = z.string().min(10, 'Password must be at least 10 characters').max(200);
export const zText = (max = 500) => z.string().trim().max(max);
export { z };
