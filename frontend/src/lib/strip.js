/* Geometry helpers for the 90-day strips. Kept out of the component file so
 * that file exports components only. */

/** Month ticks between the window ends, as percentages across the strip. */
export function monthMarks(from, to) {
  const start = new Date(from);
  const end = new Date(to);
  const span = end.getTime() - start.getTime();
  if (!(span > 0)) return [];
  const marks = [];
  const cursor = new Date(
    Date.UTC(start.getUTCFullYear(), start.getUTCMonth() + 1, 1)
  );
  while (cursor < end) {
    // Place the tick at the last day of the month, as the design does.
    const at = ((cursor.getTime() - start.getTime()) / span) * 100;
    if (at > 6 && at < 94) {
      const previous = new Date(cursor.getTime() - 86_400_000);
      marks.push({
        at,
        label: previous.toLocaleDateString('en-GB', {
          day: 'numeric', month: 'short', timeZone: 'UTC',
        }),
      });
    }
    cursor.setUTCMonth(cursor.getUTCMonth() + 1);
  }
  return marks;
}
