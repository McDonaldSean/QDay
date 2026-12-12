// Copyright (c) Sean McDonald
// SPDX-License-Identifier: MIT

using QDay.Cli;

return await QDayCommandLine.RunAsync(args, CliEnvironment.CreateReal(), CancellationToken.None);
