<?php

namespace App\Http\Controllers;

use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;

class AccountController extends Controller
{
    public function show(Request $request)
    {
        return DB::select('SELECT * FROM accounts WHERE id = ?', [$request->input('id')]);
    }
}
