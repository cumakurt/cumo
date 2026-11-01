// SPDX-License-Identifier: AGPL-3.0-only
import React,{useEffect,useState} from 'react';
import {createRoot} from 'react-dom/client';
import {explore,features} from './common.js';
function App(){const [stage,setStage]=useState(0);useEffect(features,[]);return React.createElement('section',null,React.createElement('h1',null,'React fixture '+stage),React.createElement('button',{type:'button',onClick:()=>{setStage(1);explore();}},'Navigate'));}
createRoot(document.getElementById('root')).render(React.createElement(App));
