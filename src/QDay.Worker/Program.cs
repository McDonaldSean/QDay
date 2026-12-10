// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

var builder = Host.CreateApplicationBuilder(args);

builder.AddServiceDefaults();

var host = builder.Build();
host.Run();
