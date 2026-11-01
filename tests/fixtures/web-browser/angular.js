// SPDX-License-Identifier: AGPL-3.0-only
import '@angular/compiler';
import {Component,signal} from '@angular/core';
import {bootstrapApplication} from '@angular/platform-browser';
import {explore,features} from './common.js';
class App {stage=signal(0);ngAfterViewInit(){features();}next(){this.stage.set(1);explore();}}
Component({selector:'cumo-fixture',standalone:true,template:'<h1>Angular fixture {{stage()}}</h1><button type="button" (click)="next()">Navigate</button>'})(App);
bootstrapApplication(App);
