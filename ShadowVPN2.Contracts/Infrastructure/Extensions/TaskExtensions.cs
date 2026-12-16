namespace ShadowVPN2.Contracts.Infrastructure.Extensions;

public static class TaskExtensions {
    public static async Task<TResult> Then<T, TResult>(this Task<T> task, Func<T, Task<TResult>> continuation) {
        return await continuation(await task.ConfigureAwait(false)).ConfigureAwait(false);
    }

    public static async Task<TResult> Then<T, TResult>(this Task<T> task, Func<T, TResult> continuation) {
        return continuation(await task.ConfigureAwait(false));
    }
}