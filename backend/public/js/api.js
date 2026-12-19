export async function api(path, body) {
  let response;
  try {
    response = await fetch(path, {
      method: body === undefined ? 'GET' : 'POST',
      credentials: 'same-origin',
      headers: body === undefined ? { Accept: 'application/json' } : { Accept: 'application/json', 'Content-Type': 'application/json' },
      body: body === undefined ? undefined : JSON.stringify(body),
      signal: AbortSignal.timeout(40000),
    });
  } catch (failure) {
    throw new Error(failure.name === 'TimeoutError' || failure.name === 'AbortError' ? 'The request timed out. Try a shorter input.' : 'The local service could not be reached. Check that MediShield is running.');
  }
  let result;
  try { result = await response.json(); }
  catch { throw new Error('The local service returned an unreadable response.'); }
  if (!response.ok) {
    const detail = result.fields && result.fields[0];
    const error = new Error(detail ? (detail.field ? detail.field + ': ' : '') + detail.message : result.error || 'The request could not be completed.');
    error.status = response.status;
    error.code = result.code;
    throw error;
  }
  return result;
}
