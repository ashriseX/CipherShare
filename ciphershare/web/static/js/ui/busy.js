// Runs an action from a button: shows a spinner on it, stops double clicks,
// and reports a failure the same way everywhere.
export async function withBusy(button, action, onError) {
  if (button.classList.contains('is-busy')) return undefined;
  button.classList.add('is-busy');
  button.setAttribute('aria-busy', 'true');
  try {
    return await action();
  } catch (error) {
    if (onError) onError(error);
    return undefined;
  } finally {
    button.classList.remove('is-busy');
    button.removeAttribute('aria-busy');
  }
}
