<?php

use App\Http\Controllers\AccountController;
use App\Http\Controllers\UserController;
use Illuminate\Support\Facades\Route;

Route::get('/users', [UserController::class, 'search']);
Route::get('/accounts/{id}', [AccountController::class, 'show']);
Route::get('/ping', [UserController::class, 'ping']);
