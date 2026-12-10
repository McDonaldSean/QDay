// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using QDay.Cli;

return await QDayCommandLine.Create().Parse(args).InvokeAsync();
