import { constants } from "node:fs";
import { lstat, open } from "node:fs/promises";

/**
 * Reads a regular file, or returns null for a link, directory or special file.
 *
 * Opens first and then checks the opened file, so replacing the path between
 * the check and the read cannot change what is read.
 */
export async function readRegularFile(path: string): Promise<Buffer | null> {
  let file;
  try {
    // Without O_NONBLOCK, opening a named pipe waits for a writer. Windows lacks the flag.
    file = await open(path, constants.O_RDONLY | (constants.O_NONBLOCK ?? 0));
  } catch (error) {
    // A missing path still rejects here. A link to a missing target is a link.
    await lstat(path);
    if ((error as NodeJS.ErrnoException).code === "ENOENT") return null;
    throw error;
  }
  try {
    const opened = await file.stat({ bigint: true });
    const named = await lstat(path, { bigint: true });
    if (!opened.isFile() || !named.isFile() || opened.dev !== named.dev || opened.ino !== named.ino) return null;
    return await file.readFile();
  } finally {
    await file.close();
  }
}
