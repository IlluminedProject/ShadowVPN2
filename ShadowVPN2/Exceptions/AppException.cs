namespace ShadowVPN2.Exceptions;

public class AppException(int statusCode, string message, Exception? innerException = null)
    : Exception(message, innerException) {
    public int StatusCode { get; } = statusCode;
}