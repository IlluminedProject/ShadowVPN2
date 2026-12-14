using ShadowVPN2.Contracts.Routing;

namespace ShadowVPN2.Data.SingBox;

public sealed record RouterRuntimeRuleSet(string Tag, RouterRuleSetFormat Format, string Path);