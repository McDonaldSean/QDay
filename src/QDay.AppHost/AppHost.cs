// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

var builder = DistributedApplication.CreateBuilder(args);

var mock = builder.AddDotnetProject("mockazure", "../QDay.MockAzure/QDay.MockAzure.csproj");

builder.AddDotnetProject("worker", "../QDay.Worker/QDay.Worker.csproj")
    .WaitFor(mock);

builder.Build().Run();
