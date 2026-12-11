// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

var builder = DistributedApplication.CreateBuilder(args);

builder.AddDotnetProject("worker", "../QDay.Worker/QDay.Worker.csproj");

builder.Build().Run();
