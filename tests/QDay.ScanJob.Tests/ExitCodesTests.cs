// Copyright (c) Sean McDonald
// SPDX-License-Identifier: MIT

using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;

using QDay.Core.Model;
using QDay.Core.Scoring;

namespace QDay.ScanJob.Tests;

public class ExitCodesTests
{
    private static ScanResult Result(ScanStatus status, SkipReason? skipped = null, SkipReason? unresolved = null) => new()
    {
        Status = status,
        StartedAt = new DateTimeOffset(2026, 1, 31, 6, 0, 0, TimeSpan.Zero),
        CompletedAt = new DateTimeOffset(2026, 1, 31, 6, 1, 0, TimeSpan.Zero),
        Assets = [],
        Findings = [],
        Skipped = skipped is { } reason ? [new SkippedResource { ProviderName = "azure", ResourceId = "vault", ResourceType = "vault", Reason = reason }] : [],
        Scopes = [],
        UnresolvedTargets = unresolved is { } why ? [new UnresolvedTarget { ProviderName = "azure", Kind = "subscription", Id = "id", Reason = why }] : [],
        Weights = ScoringWeights.Default,
    };

    [Fact]
    public void A_complete_scan_exits_with_0()
    {
        Assert.Equal(0, ExitCodes.For(Result(ScanStatus.Complete)));
    }

    [Theory]
    [InlineData(ScanStatus.Partial)]
    [InlineData(ScanStatus.NothingScanned)]
    [InlineData(ScanStatus.Unknown)]
    public void An_incomplete_scan_exits_with_2(ScanStatus status)
    {
        Assert.Equal(2, ExitCodes.For(Result(status, SkipReason.Forbidden)));
    }

    [Fact]
    public void A_scan_that_read_nothing_because_the_sign_in_failed_exits_with_3()
    {
        Assert.Equal(3, ExitCodes.For(Result(ScanStatus.NothingScanned, unresolved: SkipReason.AuthenticationFailed)));
        Assert.Equal(3, ExitCodes.For(Result(ScanStatus.NothingScanned, skipped: SkipReason.AuthenticationFailed)));
    }

    [Fact]
    public void A_partial_scan_with_one_failed_sign_in_is_still_incomplete()
    {
        Assert.Equal(2, ExitCodes.For(Result(ScanStatus.Partial, skipped: SkipReason.AuthenticationFailed)));
    }

    [Fact]
    public async Task Invalid_settings_exit_with_3_before_anything_is_sent()
    {
        var services = new ServiceCollection();
        services.AddLogging();
        // As Program.cs wires it, but nothing is set, so the storage is missing. Without ValidateOnStart the first use of the options fails.
        services.AddSingleton<IConfiguration>(new ConfigurationBuilder().Build());
        services.AddOptions<ScanJobOptions>().Configure<IConfiguration>(ScanJobOptions.Bind);
        services.AddSingleton<IValidateOptions<ScanJobOptions>, ScanJobOptionsValidator>();
        services.AddSingleton(provider => ScanJobSettings.From(provider.GetRequiredService<IOptions<ScanJobOptions>>().Value));
        using var provider = services.BuildServiceProvider();

        var exitCode = await ScanJobRunner.RunAsync(provider, CancellationToken.None);

        Assert.Equal(3, exitCode);
    }

    [Fact]
    public async Task A_cancelled_job_exits_with_130()
    {
        using var cancellation = new CancellationTokenSource();
        await cancellation.CancelAsync();
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddSingleton<ScanJobSettings>(_ => throw new OperationCanceledException(cancellation.Token));
        using var provider = services.BuildServiceProvider();

        var exitCode = await ScanJobRunner.RunAsync(provider, cancellation.Token);

        Assert.Equal(130, exitCode);
    }
}
