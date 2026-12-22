namespace ShadowVPN2.Data.SingBox;

internal sealed class RouterRuleSetSynchronizationException(string message, Exception? innerException = null)
    : Exception(message, innerException);