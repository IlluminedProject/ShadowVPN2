using ShadowVPN2.Contracts.Geo;
using Xunit;

namespace ShadowVPN2.Contracts.Tests;

public sealed class GeoCatalogTests {
    [Fact]
    public void Country_catalog_generates_flags_and_searches_codes_and_names() {
        Assert.Equal("🇩🇪", GeoCountryCatalog.GetFlagEmoji("de"));
        Assert.Equal("", GeoCountryCatalog.GetFlagEmoji("D1"));
        Assert.Equal("", GeoCountryCatalog.GetFlagEmoji("USA"));
        Assert.True(GeoCountryCatalog.TryGet("de", out var germany));
        Assert.Equal("Germany", germany.Name);
        Assert.Equal("DE", GeoCountryCatalog.Search("de").First().Code);
        Assert.Contains(GeoCountryCatalog.Search("finland"), country => country.Code == "FI");
        Assert.Equal(250, GeoCountryCatalog.All.Count);
        Assert.True(GeoCountryCatalog.TryGet("XK", out var kosovo));
        Assert.Equal("Kosovo", kosovo.Name);
        Assert.Contains(GeoCountryCatalog.Search("Kosovo"), country => country.Code == "XK");
        Assert.Contains(CloudflareColocationCatalog.Search("Kosovo"), location => location.Code == "PRN");
    }

    [Theory]
    [InlineData("FRA", "DE")]
    [InlineData("HEL", "FI")]
    [InlineData("AMS", "NL")]
    [InlineData("DME", "RU")]
    public void Colocation_catalog_resolves_known_locations(string code, string countryCode) {
        Assert.True(CloudflareColocationCatalog.TryGet(code.ToLowerInvariant(), out var location));
        Assert.Equal(countryCode, location.CountryCode);
        Assert.Equal(GeoCountryCatalog.GetFlagEmoji(countryCode), CloudflareColocationCatalog.GetFlagEmoji(code));
    }

    [Fact]
    public void Colocation_catalog_searches_iata_city_and_country() {
        Assert.Contains(CloudflareColocationCatalog.Search("fra"), location => location.Code == "FRA");
        Assert.Contains(CloudflareColocationCatalog.Search("Helsinki"), location => location.Code == "HEL");
        Assert.Contains(CloudflareColocationCatalog.Search("Finland"), location => location.Code == "HEL");
        Assert.Equal("FRA", CloudflareColocationCatalog.FormatDisplay("fra").Split(' ')[1]);
        Assert.Equal("ZZZ", CloudflareColocationCatalog.FormatDisplay("ZZZ"));
    }
}