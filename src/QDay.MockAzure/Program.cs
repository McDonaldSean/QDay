// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using QDay.ServiceDefaults;

var builder = WebApplication.CreateBuilder(args);

builder.AddServiceDefaults();

var app = builder.Build();

app.MapGet("/", () => "QDay.MockAzure");

app.MapDefaultEndpoints();

app.Run();
