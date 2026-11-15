namespace ShadowVPN2.Infrastructure;

public static class PublicSiteServices {
    public static IServiceCollection AddPublicSite(this IServiceCollection services) {
        services.AddHttpClient();
        services.AddSingleton<PublicSiteService>();
        return services;
    }
}